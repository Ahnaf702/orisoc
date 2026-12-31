"""Assets: what exists, how important it is, what runs on it and what is wrong with it."""

import csv
import io
import ipaddress
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from psycopg.types.json import Json
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, NotFoundError
from app.core.postgres import Postgres
from app.siem.risk import Risk, asset_risk
from app.siem.schema import clean_ip

Kind = Literal["server", "workstation", "network", "mobile", "cloud", "application", "database",
               "ot_controller", "ot_station", "iot", "unknown"]  # fmt: skip
Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, to_lower=True, min_length=1, max_length=253,
                      pattern=r"^[^\s\x00-\x1f]+$"),
]  # fmt: skip
Label = Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)]
MAX_IMPORT = 20_000


class AssetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    kind: Kind = "unknown"
    environment: Literal["it", "ot"] = "it"
    ip_addresses: list[str] = Field(default_factory=list, max_length=50)
    mac_addresses: list[Label] = Field(default_factory=list, max_length=50)
    os: Label = ""
    hardware: Label = ""
    owner: Label = ""
    location: Label = ""
    criticality: int = Field(default=2, ge=1, le=4)
    tags: list[Label] = Field(default_factory=list, max_length=30)
    external_id: Label = ""

    @field_validator("ip_addresses")
    @classmethod
    def _addresses(cls, values: list[str]) -> list[str]:
        cleaned = [clean_ip(v) for v in values]
        if "" in cleaned:
            raise ValueError(f"{values[cleaned.index('')][:60]} is not an address")
        return list(dict.fromkeys(cleaned))


class Asset(AssetInput):
    id: UUID
    source: str
    is_confirmed: bool
    first_seen: datetime
    last_seen: datetime | None
    updated_at: datetime
    software_count: int = 0
    open_vulnerabilities: int = 0
    exploited: int = 0
    highest_cvss: float = 0
    risk_score: int = 0
    risk_reasons: list[str] = []


class Software(BaseModel):
    name: Label
    version: Label = ""
    vendor: Label = ""


class Vulnerability(BaseModel):
    cve: Annotated[str, StringConstraints(to_upper=True, pattern=r"^[A-Za-z0-9][\w.:-]{2,59}$")]
    title: str = Field(default="", max_length=500)
    cvss: float = Field(default=0, ge=0, le=10)
    exploited: bool = False
    status: Literal["open", "accepted", "fixed"] = "open"


class GroupFilter(BaseModel):
    """All conditions have to be true. An empty one is ignored."""

    model_config = ConfigDict(extra="forbid")
    kinds: list[Kind] = Field(default_factory=list, max_length=11)
    environment: Literal["", "it", "ot"] = ""
    network: str = Field(default="", max_length=50)
    name_contains: str = Field(default="", max_length=100)
    tag: str = Field(default="", max_length=200)
    min_criticality: int = Field(default=1, ge=1, le=4)

    @field_validator("network")
    @classmethod
    def _network(cls, value: str) -> str:
        return str(ipaddress.ip_network(value, strict=False)) if value else ""


class AssetPage(BaseModel):
    assets: list[Asset]
    total: int
    page: int
    page_size: int
    unconfirmed: int


class ImportReport(BaseModel):
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    errors: list[str] = []


_FIELDS = tuple(AssetInput.model_fields)
_SELECT = """
SELECT a.*, coalesce(s.n, 0) AS software_count, coalesce(v.open, 0) AS open_vulnerabilities,
       coalesce(v.exploited, 0) AS exploited, coalesce(v.cvss, 0)::float AS highest_cvss
FROM assets a
LEFT JOIN (SELECT asset_id, count(*) AS n FROM asset_software GROUP BY asset_id) s
       ON s.asset_id = a.id
LEFT JOIN (SELECT asset_id, count(*) AS open, count(*) FILTER (WHERE exploited) AS exploited,
                  max(cvss) AS cvss FROM asset_vulnerabilities
                  WHERE status = 'open' AND confidence >= 50
           GROUP BY asset_id) v ON v.asset_id = a.id
"""


# The name of an asset can be the first part of a host name.
_KNOWN_AS = "if({0} IN {{names:Array(String)}}, {0}, splitByChar('.', assumeNotNull({0}))[1])"


class AssetService:
    def __init__(self, pg: Postgres, db: Database) -> None:
        self.pg = pg
        self.db = db

    # --- reading ---

    def _conditions(self, g: GroupFilter, params: dict[str, Any]) -> list[str]:
        where = []
        if g.kinds:
            where.append("a.kind = ANY(%(kinds)s)")
            params["kinds"] = g.kinds
        if g.environment:
            where.append("a.environment = %(environment)s")
            params["environment"] = g.environment
        if g.network:
            where.append(
                "EXISTS (SELECT 1 FROM unnest(a.ip_addresses) i WHERE i::inet <<= %(network)s)"
            )
            params["network"] = g.network
        if g.name_contains:
            where.append("position(lower(%(part)s) in a.name) > 0")
            params["part"] = g.name_contains
        if g.tag:
            where.append("%(tag)s = ANY(a.tags)")
            params["tag"] = g.tag
        if g.min_criticality > 1:
            where.append("a.criticality >= %(criticality)s")
            params["criticality"] = g.min_criticality
        return where

    def page(
        self, *, search: str = "", group: str = "", kind: str = "", environment: str = "",
        unconfirmed: bool = False, vulnerable: bool = False, page: int = 1, page_size: int = 50,
    ) -> AssetPage:  # fmt: skip
        params: dict[str, Any] = {}
        where = self._conditions(self.group(group), params) if group else []
        if search:
            where.append(
                "(position(lower(%(s)s) in a.name) > 0 OR position(lower(%(s)s) in lower(a.owner)) "
                "> 0 OR %(s)s = ANY(a.ip_addresses) OR position(lower(%(s)s) in lower(a.os)) > 0)"
            )
            params["s"] = search
        for column, value in (("kind", kind), ("environment", environment)):
            if value:
                where.append(f"a.{column} = %(only_{column})s")
                params[f"only_{column}"] = value
        if unconfirmed:
            where.append("NOT a.is_confirmed")
        if vulnerable:
            where.append("v.open > 0")
        clause = " AND ".join(where) or "true"
        rows = self.pg.all(
            f"{_SELECT} WHERE {clause} ORDER BY a.criticality DESC, v.cvss DESC NULLS LAST, a.name "
            "LIMIT %(limit)s OFFSET %(offset)s",
            {**params, "limit": page_size, "offset": (page - 1) * page_size},
        )
        total = self.pg.one(
            f"SELECT count(*) AS n, count(*) FILTER (WHERE NOT a.is_confirmed) AS u "
            f"FROM ({_SELECT} WHERE {clause}) a", params,
        )  # fmt: skip
        assets = [Asset(**{k: v for k, v in r.items() if k != "tenant"}) for r in rows]
        self._add_risk(assets)
        return AssetPage(assets=assets, total=total["n"] if total else 0, page=page,
                         page_size=page_size, unconfirmed=total["u"] if total else 0)  # fmt: skip

    def get(self, asset_id: UUID) -> Asset:
        row = self.pg.one(f"{_SELECT} WHERE a.id = %s", [asset_id])
        if row is None:
            raise NotFoundError("This asset does not exist.")
        asset = Asset(**{k: v for k, v in row.items() if k != "tenant"})
        self._add_risk([asset])
        return asset

    def detail(self, asset_id: UUID) -> dict[str, Any]:
        asset = self.get(asset_id)
        with self.pg.tx() as c:
            software = c.execute(
                "SELECT name, version, vendor, seen_at FROM asset_software WHERE asset_id = %s "
                "ORDER BY lower(name) LIMIT 1000", [asset_id]).fetchall()  # fmt: skip
            vulnerabilities = c.execute(
                "SELECT cve, title, cvss::float, exploited, status, source, found_at, fixed_at, "
                "origin, confidence, evidence "
                "FROM asset_vulnerabilities WHERE asset_id = %s "
                "ORDER BY status <> 'open', exploited DESC, cvss DESC, cve LIMIT 1000",
                [asset_id]).fetchall()  # fmt: skip
            needs = c.execute(
                "SELECT a.id, a.name, a.criticality, l.note FROM asset_links l "
                "JOIN assets a ON a.id = l.depends_on WHERE l.asset_id = %s ORDER BY a.name",
                [asset_id]).fetchall()  # fmt: skip
            used_by = c.execute(
                "SELECT a.id, a.name, a.criticality, l.note FROM asset_links l "
                "JOIN assets a ON a.id = l.asset_id WHERE l.depends_on = %s ORDER BY a.name",
                [asset_id]).fetchall()  # fmt: skip
            history = c.execute(
                "SELECT ts, actor, changes FROM asset_history WHERE asset_id = %s "
                "ORDER BY id DESC LIMIT 100", [asset_id]).fetchall()  # fmt: skip
        groups = [g["name"] for g in self.groups() if self._is_member(asset_id, g["name"])]
        return {"asset": asset, "software": software, "vulnerabilities": vulnerabilities,
                "depends_on": needs, "used_by": used_by, "history": history,
                "groups": groups}  # fmt: skip

    def _add_risk(self, assets: list[Asset]) -> None:
        """Alerts and behavior come from ClickHouse, in one query for the whole page."""
        if not assets:
            return
        names = [a.name for a in assets]
        rows = self.db.query(
            f"SELECT {_KNOWN_AS.format('host')} AS name, count() AS n, max(risk_score) AS worst "
            f"FROM {self.db.app}.alerts_current WHERE status IN ('new', 'investigating') "
            "AND name IN {names:Array(String)} GROUP BY name",
            {"names": names}, account="rw",
        ).rows  # fmt: skip
        alerts = {row[0]: (int(row[1]), int(row[2])) for row in rows}
        behavior = {
            row[0]: int(row[1])
            for row in self.db.query(
                f"SELECT {_KNOWN_AS.format('entity')} AS name, argMax(score, (day, score)) "
                f"FROM {self.db.analytics}.entity_risk FINAL "
                "WHERE kind = 'host' AND day >= today() - 7 AND name IN {names:Array(String)} "
                "GROUP BY name",
                {"names": names},
            ).rows
        }
        for asset in assets:
            count, worst = alerts.get(asset.name, (0, 0))
            risk = asset_risk(
                asset.criticality, highest_cvss=asset.highest_cvss,
                open_vulnerabilities=asset.open_vulnerabilities, exploited=asset.exploited,
                open_alerts=count, worst_alert=worst, entity_risk=behavior.get(asset.name, 0),
            )  # fmt: skip
            asset.risk_score, asset.risk_reasons = risk.score, risk.reasons

    def for_entity(self, host: str, *addresses: str) -> dict[str, Any] | None:
        """The asset that an event is about, found by name or address."""
        return self.pg.one(
            "SELECT a.id, a.name, a.criticality, EXISTS (SELECT 1 FROM asset_vulnerabilities v "
            "WHERE v.asset_id = a.id AND v.exploited AND v.status = 'open' "
            "AND v.confidence >= 50) AS exploited "
            "FROM assets a WHERE a.name = %(host)s OR a.name = split_part(%(host)s, '.', 1) "
            "OR a.ip_addresses && %(ips)s ORDER BY a.name = %(host)s DESC, a.criticality DESC "
            "LIMIT 1",
            {"host": host.lower(), "ips": [a for a in addresses if a]},
        )

    def posture(self) -> dict[str, Any]:
        """Figures for the overview."""
        row = self.pg.one(
            "SELECT count(*) AS assets, count(*) FILTER (WHERE NOT is_confirmed) AS unconfirmed, "
            "count(*) FILTER (WHERE environment = 'ot') AS ot, "
            "count(*) FILTER (WHERE owner = '' AND is_confirmed) AS without_owner, "
            "(SELECT count(*) FROM asset_vulnerabilities "
            "WHERE status = 'open' AND confidence >= 50) "
            "AS vulnerabilities, "
            "(SELECT count(*) FROM asset_vulnerabilities WHERE status = 'open' AND exploited "
            "AND confidence >= 50) "
            "AS exploited, (SELECT count(DISTINCT asset_id) FROM asset_vulnerabilities "
            "WHERE status = 'open' AND cvss >= 9 AND confidence >= 50) AS critical_assets "
            "FROM assets"
        )
        return dict(row or {})

    # --- writing ---

    def create(self, data: AssetInput, actor: str) -> Asset:
        with self.pg.tx() as c:
            asset_id = self._insert(c, data, "manual", confirmed=True)
            self._log(c, asset_id, actor, {"created": "manual"})
        return self.get(asset_id)

    def update(self, asset_id: UUID, data: AssetInput, actor: str) -> Asset:
        with self.pg.tx() as c:
            row = c.execute("SELECT * FROM assets WHERE id = %s FOR UPDATE", [asset_id]).fetchone()
            if row is None:
                raise NotFoundError("This asset does not exist.")
            self._change(c, row, data.model_dump(), actor, confirm=True)
        return self.get(asset_id)

    def delete(self, asset_id: UUID) -> str:
        row = self.pg.one("DELETE FROM assets WHERE id = %s RETURNING name", [asset_id])
        if row is None:
            raise NotFoundError("This asset does not exist.")
        return str(row["name"])

    @staticmethod
    def _insert(c: Any, data: AssetInput, source: str, *, confirmed: bool,
                seen: datetime | None = None) -> UUID:  # fmt: skip
        values = {**data.model_dump(), "source": source, "is_confirmed": confirmed,
                  "last_seen": seen, "first_seen": seen or datetime.now(UTC)}  # fmt: skip
        columns = ", ".join(values)
        marks = ", ".join(f"%({name})s" for name in values)
        row = c.execute(
            f"INSERT INTO assets ({columns}) VALUES ({marks}) RETURNING id", values
        ).fetchone()
        return UUID(str(row["id"]))

    def _change(
        self, c: Any, row: dict[str, Any], values: dict[str, Any], actor: str, *, confirm: bool
    ) -> bool:
        changes = {k: [row[k], v] for k, v in values.items() if k in _FIELDS and row[k] != v}
        if confirm and not row["is_confirmed"]:
            changes["is_confirmed"] = [False, True]
        if not changes:
            return False
        assignments = ", ".join(f"{name} = %({name})s" for name in changes)
        c.execute(
            f"UPDATE assets SET {assignments}, updated_at = now() WHERE id = %(id)s",
            {**{name: change[1] for name, change in changes.items()}, "id": row["id"]},
        )
        self._log(c, row["id"], actor, changes)
        return True

    @staticmethod
    def _log(c: Any, asset_id: UUID, actor: str, changes: dict[str, Any]) -> None:
        c.execute(
            "INSERT INTO asset_history (asset_id, actor, changes) VALUES (%s, %s, %s)",
            [asset_id, actor, Json(changes, dumps=lambda v: json.dumps(v, default=str))],
        )

    # --- import ---

    def import_assets(self, content: str, source: str, actor: str) -> ImportReport:
        """CSV with a header line, or a JSON list. Existing assets change only where the file has
        a value. Lists use ; between their values."""
        report = ImportReport()
        records = _records(content)
        with self.pg.tx() as c:
            for number, record in enumerate(records, start=1):
                given = {k: v for k, v in record.items() if v not in ("", None, [])}
                software, unknown = given.pop("software", None), set(given) - set(_FIELDS)
                try:
                    if unknown:
                        raise ValueError(f"there is no column {sorted(unknown)[0]}")
                    data = AssetInput(**{k: _listed(k, v) for k, v in given.items()})
                except (ValidationError, ValueError) as exc:
                    if len(report.errors) < 100:
                        report.errors.append(f"Record {number}: {_problem(exc)}")
                    continue
                row = c.execute(
                    "SELECT * FROM assets WHERE name = %s FOR UPDATE", [data.name]
                ).fetchone()
                if row is None:
                    asset_id = self._insert(c, data, source, confirmed=True)
                    self._log(c, asset_id, actor, {"created": source})
                    report.created += 1
                else:
                    asset_id = row["id"]
                    values = {k: getattr(data, k) for k in given}
                    changed = self._change(c, row, values, actor, confirm=True)
                    report.updated += changed
                    report.unchanged += not changed
                if software:
                    self._software(c, asset_id, _software_list(software))
        return report

    def _software(self, c: Any, asset_id: UUID, items: Iterable[Software]) -> None:
        for item in items:
            c.execute(
                "INSERT INTO asset_software (asset_id, name, version, vendor) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT (asset_id, name) DO UPDATE SET "
                "version = excluded.version, vendor = excluded.vendor, seen_at = now()",
                [asset_id, item.name, item.version, item.vendor],
            )

    def set_software(self, asset_id: UUID, items: list[Software], actor: str) -> int:
        """Replace the list. What disappeared goes into the history of the asset."""
        self.get(asset_id)
        with self.pg.tx() as c:
            rows = c.execute(
                "SELECT name, version FROM asset_software WHERE asset_id = %s", [asset_id]
            ).fetchall()
            before = {r["name"]: r["version"] for r in rows}
            now = {i.name: i.version for i in items}
            c.execute("DELETE FROM asset_software WHERE asset_id = %s", [asset_id])
            self._software(c, asset_id, items)
            changes = {
                "software_added": sorted(now.keys() - before.keys())[:50],
                "software_removed": sorted(before.keys() - now.keys())[:50],
                "software_changed": sorted(n for n in now.keys() & before.keys()
                                           if now[n] != before[n])[:50],
            }  # fmt: skip
            if any(changes.values()):
                self._log(c, asset_id, actor, {k: v for k, v in changes.items() if v})
        return len(now)

    def import_vulnerabilities(self, content: str, source: str, actor: str) -> ImportReport:
        """Findings of a scanner: CSV or JSON with asset (name or address), cve, title, cvss,
        exploited. A finding that this source no longer reports for an asset counts as fixed."""
        report = ImportReport()
        seen: dict[UUID, set[str]] = {}
        with self.pg.tx() as c:
            for number, record in enumerate(_records(content), start=1):
                target = str(record.pop("asset", "") or "").strip().lower()
                row = c.execute(
                    "SELECT id FROM assets WHERE name = %s OR %s = ANY(ip_addresses) "
                    "ORDER BY name = %s DESC LIMIT 1", [target, target, target]
                ).fetchone()  # fmt: skip
                try:
                    if row is None:
                        raise ValueError(f"there is no asset {target or '(empty)'}")
                    given = {k: v for k, v in record.items() if v not in ("", None)}
                    item = Vulnerability(**{k: v for k, v in given.items()
                                            if k in Vulnerability.model_fields})  # fmt: skip
                except (ValidationError, ValueError) as exc:
                    if len(report.errors) < 100:
                        report.errors.append(f"Record {number}: {_problem(exc)}")
                    continue
                found = c.execute(
                    "INSERT INTO asset_vulnerabilities (asset_id, cve, title, cvss, exploited, "
                    "status, source) VALUES (%(id)s, %(cve)s, %(title)s, %(cvss)s, %(exploited)s, "
                    "%(status)s, %(source)s) ON CONFLICT (asset_id, cve) DO UPDATE SET "
                    "title = excluded.title, cvss = excluded.cvss, exploited = excluded.exploited, "
                    "status = CASE WHEN asset_vulnerabilities.status = 'accepted' THEN 'accepted' "
                    "ELSE excluded.status END, fixed_at = NULL, source = excluded.source, "
                    "origin = 'scanner', confidence = 100, evidence = '' "
                    "RETURNING xmax = 0 AS is_new",
                    {**item.model_dump(), "id": row["id"], "source": source},
                ).fetchone()
                report.created += bool(found and found["is_new"])
                report.updated += not (found and found["is_new"])
                seen.setdefault(row["id"], set()).add(item.cve)
            for asset_id, cves in seen.items():
                gone = c.execute(
                    "UPDATE asset_vulnerabilities SET status = 'fixed', fixed_at = now() "
                    "WHERE asset_id = %s AND source = %s AND status = 'open' AND NOT cve = ANY(%s) "
                    "RETURNING cve", [asset_id, source, list(cves)]
                ).fetchall()  # fmt: skip
                fixed = [g["cve"] for g in gone][:100]
                self._log(c, asset_id, actor,
                          {"scan": source, "findings": len(cves), "fixed": fixed})  # fmt: skip
        return report

    def set_vulnerability(self, asset_id: UUID, cve: str, status: str, actor: str) -> None:
        with self.pg.tx() as c:
            changed = c.execute(
                "UPDATE asset_vulnerabilities SET status = %(status)s, fixed_at = "
                "CASE WHEN %(status)s = 'fixed' THEN now() END WHERE asset_id = %(id)s "
                "AND cve = %(cve)s", {"status": status, "id": asset_id, "cve": cve},
            ).rowcount  # fmt: skip
            if not changed:
                raise NotFoundError("This vulnerability is not recorded for the asset.")
            self._log(c, asset_id, actor, {cve: status})

    # --- links and groups ---

    def link(self, asset_id: UUID, depends_on: UUID, note: str, actor: str) -> None:
        if asset_id == depends_on:
            raise BadRequestError("An asset cannot depend on itself.")
        with self.pg.tx() as c:
            c.execute(
                "INSERT INTO asset_links (asset_id, depends_on, note) VALUES (%s, %s, %s) "
                "ON CONFLICT (asset_id, depends_on) DO UPDATE SET note = excluded.note",
                [asset_id, depends_on, note],
            )
            self._log(c, asset_id, actor, {"depends_on": str(depends_on)})

    def unlink(self, asset_id: UUID, depends_on: UUID, actor: str) -> None:
        with self.pg.tx() as c:
            if not c.execute(
                "DELETE FROM asset_links WHERE asset_id = %s AND depends_on = %s",
                [asset_id, depends_on],
            ).rowcount:
                raise NotFoundError("This dependency does not exist.")
            self._log(c, asset_id, actor, {"no_longer_depends_on": str(depends_on)})

    def groups(self) -> list[dict[str, Any]]:
        groups = self.pg.all("SELECT name, filter, updated_by FROM asset_groups ORDER BY name")
        for group in groups:
            params: dict[str, Any] = {}
            where = self._conditions(GroupFilter(**group["filter"]), params)
            row = self.pg.one(
                f"SELECT count(*) AS n FROM assets a WHERE {' AND '.join(where) or 'true'}", params
            )
            group["members"] = row["n"] if row else 0
        return groups

    def group(self, name: str) -> GroupFilter:
        row = self.pg.one("SELECT filter FROM asset_groups WHERE name = %s", [name])
        if row is None:
            raise NotFoundError("This group does not exist.")
        return GroupFilter(**row["filter"])

    def _is_member(self, asset_id: UUID, name: str) -> bool:
        params: dict[str, Any] = {"id": asset_id}
        where = ["a.id = %(id)s", *self._conditions(self.group(name), params)]
        return (
            self.pg.one(f"SELECT 1 FROM assets a WHERE {' AND '.join(where)}", params) is not None
        )

    def save_group(self, name: str, data: GroupFilter, actor: str) -> None:
        self.pg.run(
            "INSERT INTO asset_groups (name, filter, updated_by) VALUES (%s, %s, %s) "
            "ON CONFLICT (tenant, name) DO UPDATE SET filter = excluded.filter, "
            "updated_by = excluded.updated_by", [name, Json(data.model_dump()), actor],
        )  # fmt: skip

    def delete_group(self, name: str) -> None:
        if not self.pg.run("DELETE FROM asset_groups WHERE name = %s", [name]):
            raise NotFoundError("This group does not exist.")

    # --- discovery ---

    def discover(self, hours: int = 24) -> list[str]:
        """Hosts that send logs, and internal addresses in network flows. Returns new names."""
        hosts = self.db.query(
            "SELECT lower(e.host) AS name, max(e.timestamp) AS seen, "
            "topK(1)(e.source_type)[1] AS kind "
            f"FROM {self.db.analytics}.security_events AS e "
            "WHERE e.timestamp > now() - toIntervalHour({h:UInt32}) AND name != '' "
            "AND e.source_type NOT IN ('aws_cloudtrail', 'microsoft_cloud', 'gcp_audit', 'okta', "
            "'flow') GROUP BY name ORDER BY name LIMIT 5000",
            {"h": hours},
        ).rows
        devices = self.db.query(
            f"SELECT src_ip, max(timestamp) FROM {self.db.analytics}.security_events "
            "WHERE timestamp > now() - toIntervalHour({h:UInt32}) AND source_type = 'flow' "
            "AND direction IN ('outbound', 'internal') GROUP BY src_ip HAVING count() >= 3 "
            "ORDER BY src_ip LIMIT 5000",
            {"h": hours},
        ).rows
        new = []
        with self.pg.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext('discover ' || current_tenant()))")
            known = {r["name"]: r for r in c.execute("SELECT id, name, ip_addresses FROM assets")}
            addresses = {ip for r in known.values() for ip in r["ip_addresses"]}
            for full_name, seen, kind in hosts:
                # Windows writes dc01.corp.example, and an inventory often says dc01.
                short = full_name.split(".")[0]
                name = short if full_name not in known and short in known else full_name
                if name in known:
                    c.execute(
                        "UPDATE assets SET last_seen = greatest(last_seen, %s) WHERE name = %s",
                        [seen, name],
                    )
                    continue
                if clean_ip(name) and name in addresses:
                    continue
                if not re.fullmatch(r"[^\s\x00-\x1f]{1,253}", name):
                    continue
                # The sender can be a relay, so its address is only used when it is the name.
                data = AssetInput(name=name, kind=_GUESS.get(kind, "unknown"),
                                  ip_addresses=[name] if clean_ip(name) else [])  # fmt: skip
                self._log(c, self._insert(c, data, "logs", confirmed=False, seen=seen),
                          "discovery", {"created": "seen in logs"})  # fmt: skip
                known[name] = {"id": None, "name": name, "ip_addresses": data.ip_addresses}
                addresses.update(data.ip_addresses)
                new.append(name)
            for ip, seen in devices:
                if ip in addresses or ip in known:
                    c.execute("UPDATE assets SET last_seen = greatest(last_seen, %s) "
                              "WHERE %s = ANY(ip_addresses)", [seen, ip])  # fmt: skip
                    continue
                data = AssetInput(name=ip, ip_addresses=[ip])
                self._log(c, self._insert(c, data, "flows", confirmed=False, seen=seen),
                          "discovery", {"created": "seen in network flows"})  # fmt: skip
                new.append(ip)
        return new


_GUESS: dict[str, Kind] = {
    "windows": "workstation", "linux": "server", "fortigate": "network", "paloalto": "network",
    "cisco": "network", "web": "server", "postgresql": "database", "mysql": "database",
}  # fmt: skip


def _records(content: str) -> list[dict[str, Any]]:
    text = content.lstrip("\ufeff").strip()
    if text[:1] in "[{" and text:
        try:
            loaded = json.loads(text)
        except ValueError as exc:
            raise BadRequestError("The file is not valid JSON.") from exc
        for key in ("result", "assets", "items", "data"):  # as CMDBs wrap their lists
            if isinstance(loaded, dict) and isinstance(loaded.get(key), list):
                loaded = loaded[key]
        if not isinstance(loaded, list) or not all(isinstance(r, dict) for r in loaded):
            raise BadRequestError("The file has to hold a list of objects.")
        records: list[dict[str, Any]] = loaded
    else:
        try:
            records = [
                {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k}
                for row in csv.DictReader(io.StringIO(text))
            ]
        except csv.Error as exc:
            raise BadRequestError("The file is not valid CSV.") from exc
    if not records:
        raise BadRequestError("The file has no records.")
    if len(records) > MAX_IMPORT:
        raise BadRequestError(f"Import at most {MAX_IMPORT:,} records at a time.")
    return records


def _listed(name: str, value: Any) -> Any:
    if name in ("ip_addresses", "mac_addresses", "tags") and isinstance(value, str):
        return [part.strip() for part in value.split(";") if part.strip()]
    return value


def _software_list(value: Any) -> list[Software]:
    """[{"name": ..., "version": ...}], or "nginx 1.30; openssl 3.5" in a CSV file."""
    if isinstance(value, list):
        return [Software(**item) for item in value[:2000] if isinstance(item, dict)]
    items = []
    for part in str(value).split(";"):
        words = part.split()
        has_version = len(words) > 1 and words[-1][:1].isdigit()
        if words:
            name = " ".join(words[:-1] if has_version else words)
            items.append(Software(name=name, version=words[-1] if has_version else ""))
    return items


def _problem(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        error = exc.errors(include_url=False, include_input=False)[0]
        where = ".".join(str(p) for p in error["loc"][:1])
        return f"{where}: {str(error['msg']).removeprefix('Value error, ')}"
    return str(exc)


__all__ = ["Asset", "AssetInput", "AssetService", "Risk"]
