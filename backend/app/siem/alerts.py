"""Alerts: storage, the analyst's workflow, and the history of each alert."""

import json
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.core.clickhouse import Database
from app.core.config import Severity
from app.core.errors import BadRequestError, NotFoundError

Status = Literal["new", "investigating", "resolved", "false_positive"]
OPEN: tuple[Status, ...] = ("new", "investigating")
ActivityKind = Literal["created", "updated", "status", "assignee", "note", "enrichment", "summary"]
ENTITY_FIELDS = ("src_ip", "dst_ip", "user", "target_user", "host", "domain", "file_hash",
                 "process", "threat_indicator")  # fmt: skip


class Evidence(BaseModel):
    """A search that shows the events behind an alert."""

    label: str
    query: str
    start: datetime
    end: datetime
    count: int


AlertSort = Literal["recent", "risk", "newest"]
_ORDER: dict[AlertSort, str] = {
    "recent": "last_seen DESC", "risk": "risk_score DESC, last_seen DESC",
    "newest": "created_at DESC",
}  # fmt: skip


def counted(number: int, noun: str) -> str:
    return f"{number:,} {noun}{'' if number == 1 else 's'}"


class Alert(BaseModel):
    id: UUID
    rule_id: UUID
    rule_name: str
    title: str
    description: str
    severity: Severity
    status: Status
    assignee: str = ""
    group_key: str = ""
    mitre: list[str] = []
    first_seen: datetime
    last_seen: datetime
    event_count: int
    src_ip: str = ""
    dst_ip: str = ""
    user: str = ""
    host: str = ""
    entities: dict[str, list[str]] = {}
    evidence: list[Evidence] = []
    threat_score: int = 0
    confidence: int = 60
    risk_score: int = 0
    risk_reasons: list[str] = []
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None = None
    closed_at: datetime | None = None


class Activity(BaseModel):
    id: UUID
    ts: datetime
    kind: ActivityKind
    actor: str
    text: str
    data: dict[str, Any] = {}


class AlertDetail(BaseModel):
    alert: Alert
    activity: list[Activity]
    related: list[Alert]


class AlertPage(BaseModel):
    alerts: list[Alert]
    total: int
    page: int
    page_size: int
    open_by_severity: dict[str, int]


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Status | None = None
    assignee: str | None = Field(default=None, max_length=254)
    note: str = Field(default="", max_length=5000)


STATE_FIELDS = ("status", "assignee", "acknowledged_at", "closed_at")
COLUMNS = [*(f for f in Alert.model_fields if f not in STATE_FIELDS), "version"]


class AlertService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.alerts_current"  # detection's part and the analyst's part
        self.activity_table = f"{db.app}.alert_activity"
        self._lock = threading.Lock()

    # --- reading ---

    def _select(self, where: str, params: dict[str, Any], tail: str = "") -> list[Alert]:
        rows = self.db.query(
            f"SELECT {', '.join(Alert.model_fields)} FROM {self.table} WHERE {where} {tail}",
            params,
            account="rw",
        ).dicts()
        for row in rows:
            row["entities"] = json.loads(row["entities"] or "{}")
            row["evidence"] = json.loads(row["evidence"] or "[]")
            row["risk_reasons"] = json.loads(row["risk_reasons"] or "[]")
        return [Alert(**row) for row in rows]

    def get(self, alert_id: UUID) -> Alert:
        found = self._select("id = {id:UUID}", {"id": str(alert_id)})
        if not found:
            raise NotFoundError("This alert does not exist.")
        return found[0]

    def many(self, ids: list[UUID]) -> list[Alert]:
        if not ids:
            return []
        return self._select(
            "id IN {ids:Array(UUID)}", {"ids": [str(i) for i in ids]}, "ORDER BY first_seen, id"
        )

    def page(
        self, *, page: int = 1, page_size: int = 50, status: list[str] | None = None,
        severity: list[str] | None = None, assignee: str = "", search: str = "",
        start: datetime | None = None, end: datetime | None = None, sort: AlertSort = "recent",
    ) -> AlertPage:  # fmt: skip
        where: list[str] = ["1"]
        params: dict[str, Any] = {}
        if status:
            where.append("status IN {status:Array(String)}")
            params["status"] = status
        if severity:
            where.append("toString(severity) IN {severity:Array(String)}")
            params["severity"] = severity
        if assignee:
            where.append("assignee = {assignee:String}")
            params["assignee"] = "" if assignee == "nobody" else assignee
        if search:
            where.append(
                "positionCaseInsensitiveUTF8(concat(title, ' ', entities), {s:String}) > 0"
            )
            params["s"] = search
        if start:
            where.append("last_seen >= {start:DateTime64(3, 'UTC')}")
            params["start"] = start
        if end:
            where.append("first_seen <= {end:DateTime64(3, 'UTC')}")
            params["end"] = end
        clause = " AND ".join(where)
        alerts = self._select(
            clause, {**params, "limit": page_size, "offset": (page - 1) * page_size},
            f"ORDER BY {_ORDER[sort]}, id LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}",
        )  # fmt: skip
        total = self.db.query(
            f"SELECT count() FROM {self.table} WHERE {clause}", params, account="rw"
        )
        return AlertPage(
            alerts=alerts, total=int(total.rows[0][0]), page=page, page_size=page_size,
            open_by_severity=self.open_by_severity(),
        )  # fmt: skip

    def untouched(self) -> list[Alert]:
        """New alerts of the last two days that nobody took."""
        return self._select("status = 'new' AND assignee = '' AND created_at > now() - INTERVAL "
                            "2 DAY", {}, "ORDER BY created_at LIMIT 1000")  # fmt: skip

    def closed_as(self, status: str, since: datetime) -> list[Alert]:
        return self._select(
            "status = {st:String} AND closed_at > {since:DateTime64(3, 'UTC')}",
            {"st": status, "since": since},
            "ORDER BY closed_at DESC LIMIT 5000",
        )

    def open_by_severity(self) -> dict[str, int]:
        rows = self.db.query(
            f"SELECT toString(severity), count() FROM {self.table} "
            "WHERE status IN ('new', 'investigating') GROUP BY severity",
            account="rw",
        ).rows
        return {name: int(count) for name, count in rows}

    def detail(self, alert_id: UUID) -> AlertDetail:
        alert = self.get(alert_id)
        rows = self.db.query(
            f"SELECT id, ts, kind, actor, text, data FROM {self.activity_table} "
            "WHERE alert_id = {id:UUID} ORDER BY ts, id LIMIT 500",
            {"id": str(alert_id)},
            account="rw",
        ).dicts()
        for row in rows:
            row["data"] = json.loads(row["data"] or "{}")
        return AlertDetail(
            alert=alert, activity=[Activity(**r) for r in rows], related=self.related(alert)
        )

    def related(self, alert: Alert) -> list[Alert]:
        """Other alerts about the same address, user or host, a week around this one."""
        clauses, params = [], {
            "id": str(alert.id), "from": alert.first_seen - timedelta(days=7),
            "to": alert.last_seen + timedelta(days=7),
        }  # fmt: skip
        for name in ("src_ip", "dst_ip", "user", "host"):
            if value := getattr(alert, name):
                clauses.append(
                    f"has(JSONExtract(entities, '{name}', 'Array(String)'), {{{name}:String}})"
                )
                params[name] = value
        if not clauses:
            return []
        return self._select(
            f"id != {{id:UUID}} AND last_seen >= {{from:DateTime64(3, 'UTC')}} "
            f"AND first_seen <= {{to:DateTime64(3, 'UTC')}} AND ({' OR '.join(clauses)})",
            params, "ORDER BY last_seen DESC LIMIT 20",
        )  # fmt: skip

    def for_group(self, rule_id: UUID, group_key: str, since: datetime) -> list[Alert]:
        return self._select(
            "rule_id = {rule:UUID} AND group_key = {key:String} "
            "AND last_seen >= {since:DateTime64(3, 'UTC')}",
            {"rule": str(rule_id), "key": group_key, "since": since}, "ORDER BY last_seen DESC",
        )  # fmt: skip

    # --- writing ---

    def write(self, alert: Alert) -> None:
        row = alert.model_dump()
        row["entities"] = json.dumps(alert.entities)
        row["evidence"] = json.dumps([e.model_dump(mode="json") for e in alert.evidence])
        row["risk_reasons"] = json.dumps(alert.risk_reasons)
        row["version"] = time.time_ns()
        self.db.insert(f"{self.db.app}.alerts", [[row[c] for c in COLUMNS]], COLUMNS)

    def _write_state(self, alert: Alert) -> None:
        self.db.insert(
            f"{self.db.app}.alert_state",
            [[alert.id, *(getattr(alert, f) for f in STATE_FIELDS), alert.updated_at,
              time.time_ns()]],
            ["alert_id", *STATE_FIELDS, "updated_at", "version"],
        )  # fmt: skip

    def add_activity(
        self, alert_id: UUID, kind: ActivityKind, actor: str, text: str,
        data: dict[str, Any] | None = None,
    ) -> None:  # fmt: skip
        self.db.insert(
            self.activity_table,
            [[alert_id, datetime.now(UTC), uuid4(), kind, actor, text,
              json.dumps(data or {}, default=str)]],
            ["alert_id", "ts", "id", "kind", "actor", "text", "data"],
        )  # fmt: skip

    def update(self, alert_id: UUID, change: AlertUpdate, actor: str) -> Alert:
        with self._lock:
            alert = self.get(alert_id)
            now = datetime.now(UTC)
            notes: list[tuple[ActivityKind, str]] = []
            if change.status and change.status != alert.status:
                notes.append(("status", f"{alert.status} to {change.status}"))
                alert.status = change.status
                alert.acknowledged_at = alert.acknowledged_at or now
                alert.closed_at = None if change.status in OPEN else now
            if change.assignee is not None and change.assignee != alert.assignee:
                notes.append(("assignee", change.assignee or "nobody"))
                alert.assignee = change.assignee
            if not notes and not change.note.strip():
                raise BadRequestError("Nothing was changed.")
            if notes:
                alert.updated_at = now
                self._write_state(alert)
        for kind, text in notes:
            self.add_activity(alert_id, kind, actor, text)
        if change.note.strip():
            self.add_activity(alert_id, "note", actor, change.note.strip())
        return alert

    def extend(self, alert_id: UUID, changes: dict[str, Any]) -> Alert:
        """Detection found more events."""
        alert = self.get(alert_id)
        updated = alert.model_copy(update={**changes, "updated_at": datetime.now(UTC)})
        self.write(updated)
        return updated
