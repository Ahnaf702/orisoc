"""The threat hunting workspace: saved searches, history, templates, windows and correlation."""

from collections import defaultdict
from datetime import datetime
from itertools import pairwise
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.core.errors import BadRequestError, NotFoundError
from app.core.postgres import Postgres
from app.services.semantic import TimeRange
from app.siem.logs import LogSearchService
from app.siem.query import QueryError, parse_query
from app.siem.schema import FIELDS

HISTORY = 200


class SearchInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]
    query: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    note: str = Field(default="", max_length=1000)
    is_shared: bool = False

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        try:
            parse_query(value)
        except QueryError as exc:
            raise ValueError(str(exc)) from exc
        return value


class SavedSearch(SearchInput):
    id: UUID
    owner: str
    updated_at: datetime


class Template(BaseModel):
    title: str
    question: str
    query: str
    mitre: list[str]
    group: str


def _t(group: str, title: str, question: str, query: str, *mitre: str) -> Template:
    return Template(group=group, title=title, question=question, query=query, mitre=list(mitre))


# ... stands for a value that the analyst fills in.
TEMPLATES = [
    _t("One subject", "Everything about a user", "What did this account do?", "user:..."),
    _t("One subject", "Everything about a computer", "What happened on it?", "host:..."),
    _t("One subject", "Everything from an address", "What did this address do?", "src_ip:..."),
    _t("One subject", "Everything to an address", "Who contacted this address?", "dst_ip:..."),
    _t("One subject", "A file by its hash", "Where was this file seen?", "file_hash:..."),
    _t("Payments", "Large payments", "Who entered or approved them?",
       "action:payment_created,payment_approved fields.amount_minor>=100000000", "T1657"),
    _t("Payments", "Changes of beneficiaries", "Who changed where money goes?",
       "action:beneficiary_changed", "T1565.001"),
    _t("Payments", "Customer records", "Who reads many of them?", "action:customer_record_read", "T1213"),
    _t("Access", "Logons from outside", "Who signs in from the internet?",
       "action:logon outcome:success direction:inbound,external", "T1078", "T1133"),
    _t("Access", "Remote desktop sessions", "Who uses remote desktop, and from where?",
       "source_type:windows action:logon outcome:success fields.LogonType:10", "T1021.001"),
    _t("Access", "New accounts and rights", "Which accounts and memberships are new?",
       "action:account_created,group_member_added", "T1136", "T1098"),
    _t("Execution", "Script engines", "Which scripts run, and who started them?",
       "action:process_start process:powershell.exe,pwsh.exe,wscript.exe,cscript.exe,mshta.exe",
       "T1059"),
    _t("Execution", "Programs in user folders", "What runs from folders that users can write to?",
       r"action:process_start process_path:*\appdata\*,*\temp\*,*\public\*", "T1204.002"),
    _t("Execution", "Children of Office programs", "Did a document start something?",
       "action:process_start parent_process:winword.exe,excel.exe,powerpnt.exe,outlook.exe",
       "T1566.001"),
    _t("Persistence", "Services and tasks", "What was set up to start again by itself?",
       "action:service_installed,task_created", "T1543.003", "T1053.005"),
    _t("Persistence", "Autostart entries", "What starts at logon?",
       r"action:registry_changed file_path:*\currentversion\run*", "T1547.001"),
    _t("Evasion", "DLLs without a signature", "Which programs load unsigned DLLs?",
       "action:image_loaded fields.signed:false", "T1574.001"),
    _t("Evasion", "Changes to logging", "Did somebody touch the logs?",
       "action:log_cleared,logging_disabled", "T1070.001"),
    _t("Network", "Large transfers to outside", "What leaves the network?",
       "direction:outbound bytes_out>50000000", "T1048"),
    _t("Network", "Unusual ports to outside", "Which ports are not the usual ones?",
       "direction:outbound outcome:success -dst_port:53,80,123,443,587,993", "T1571"),
    _t("Network", "Known indicators", "Which events match threat intelligence?",
       "threat_indicator:*", "T1071"),
]  # fmt: skip


class HuntService:
    def __init__(self, pg: Postgres, logs: LogSearchService) -> None:
        self.pg = pg
        self.logs = logs
        self.db = logs.db

    # --- saved searches and history ---

    def saved(self, user: str) -> list[SavedSearch]:
        rows = self.pg.all(
            "SELECT id, name, query, note, is_shared, owner, updated_at FROM saved_searches "
            "WHERE owner = %s OR is_shared ORDER BY lower(name)", [user]
        )  # fmt: skip
        return [SavedSearch(**r) for r in rows]

    def save(self, data: SearchInput, user: str, search_id: UUID | None = None) -> SavedSearch:
        values = {**data.model_dump(), "owner": user, "id": search_id}
        if search_id:
            row = self.pg.one(
                "UPDATE saved_searches SET name = %(name)s, query = %(query)s, note = %(note)s, "
                "is_shared = %(is_shared)s, updated_at = now() WHERE id = %(id)s "
                "AND owner = %(owner)s RETURNING *", values,
            )  # fmt: skip
        else:
            row = self.pg.one(
                "INSERT INTO saved_searches (name, query, note, is_shared, owner) VALUES "
                "(%(name)s, %(query)s, %(note)s, %(is_shared)s, %(owner)s) RETURNING *", values,
            )  # fmt: skip
        if row is None:
            raise NotFoundError("This search does not exist, or it belongs to somebody else.")
        return SavedSearch(**{k: v for k, v in row.items() if k != "tenant"})

    def delete(self, search_id: UUID, user: str, is_admin: bool) -> None:
        if not self.pg.run("DELETE FROM saved_searches WHERE id = %s AND (owner = %s OR %s)",
                           [search_id, user, is_admin]):  # fmt: skip
            raise NotFoundError("This search does not exist, or it belongs to somebody else.")

    def remember(self, query: str, user: str, matches: int) -> None:
        """The same search again moves to the top instead of filling the list."""
        if not query.strip():
            return
        with self.pg.tx() as c:
            c.execute("DELETE FROM search_history WHERE owner = %s AND query = %s", [user, query])
            c.execute("INSERT INTO search_history (owner, query, matches) VALUES (%s, %s, %s)",
                      [user, query, matches])  # fmt: skip
            c.execute(
                "DELETE FROM search_history WHERE owner = %s AND id NOT IN (SELECT id FROM "
                "search_history WHERE owner = %s ORDER BY id DESC LIMIT %s)", [user, user, HISTORY]
            )  # fmt: skip

    def history(self, user: str) -> list[dict[str, Any]]:
        return self.pg.all(
            "SELECT query, ran_at, matches FROM search_history WHERE owner = %s ORDER BY id DESC "
            "LIMIT 50", [user]
        )  # fmt: skip

    def forget(self, user: str) -> None:
        self.pg.run("DELETE FROM search_history WHERE owner = %s", [user])

    # --- analysis ---

    def _group(self, field: str) -> str:
        if field not in FIELDS or not FIELDS[field].groupable:
            raise BadRequestError(f"{field} is not a field that can be counted.")
        return f"toString(e.{field})"

    def windows(
        self, query: str, time_range: TimeRange, group: str, minutes: int,
        metric: Literal["count", "distinct"], of: str, threshold: int,
    ) -> list[dict[str, Any]]:  # fmt: skip
        """The busiest window of this length for each value. The windows overlap by half, so that
        a burst is not cut in two."""
        key = self._group(group)
        measure = f"uniqExact({self._group(of)})" if metric == "distinct" else "count()"
        where, params = self.logs.where(query, time_range)
        step = max(1, minutes * 30)
        start = f"toStartOfInterval(e.timestamp, INTERVAL {step} SECOND)"
        rows = self.db.query(
            f"SELECT k, max(n) AS most, argMax(w, n) AS starts, sum(n) FROM ("
            f"SELECT {key} AS k, arrayJoin([{start}, {start} - INTERVAL {step} SECOND]) AS w, "
            f"{measure} AS n FROM {self.logs.table} WHERE {where} AND k NOT IN ('', '0') "
            "GROUP BY k, w) GROUP BY k HAVING most >= {threshold:UInt64} "
            "ORDER BY most DESC, k LIMIT 100",
            {**params, "threshold": threshold},
        ).rows
        return [
            {"value": k, "most": int(n), "starts": w, "minutes": minutes} for k, n, w, _ in rows
        ]

    def statistics(self, query: str, time_range: TimeRange, group: str) -> dict[str, Any]:
        """How often each value occurs, and which ones are rare or far above the rest."""
        key = self._group(group)
        where, params = self.logs.where(query, time_range)
        rows = self.db.query(
            f"SELECT {key} AS k, count() AS n, uniq(e.host) AS hosts, uniq(e.user) AS users, "
            f"min(e.timestamp) AS first, max(e.timestamp) AS last FROM {self.logs.table} "
            f"WHERE {where} AND k NOT IN ('', '0') GROUP BY k ORDER BY n DESC LIMIT 10000", params,
        ).dicts()  # fmt: skip
        if not rows:
            return {"field": group, "values": 0, "median": 0, "often": [], "rare": []}
        counts = sorted(int(r["n"]) for r in rows)
        middle = counts[len(counts) // 2]
        return {"field": group, "values": len(rows), "median": middle,
                "often": rows[:20], "rare": rows[::-1][:20]}  # fmt: skip

    def correlate(self, query: str, time_range: TimeRange, limit: int = 400) -> dict[str, Any]:
        """Which users, computers and addresses occur together, as a graph."""
        where, params = self.logs.where(query, time_range)
        rows = self.db.query(
            "SELECT e.user, e.host, e.src_ip, e.dst_ip, count() AS n, "
            "uniqExact(e.source_name) AS sources, toString(max(e.severity)) AS severity "
            f"FROM {self.logs.table} WHERE {where} GROUP BY e.user, e.host, e.src_ip, e.dst_ip "
            f"ORDER BY n DESC LIMIT {int(limit)}", params,
        ).rows  # fmt: skip
        nodes: dict[tuple[str, str], int] = defaultdict(int)
        edges: dict[tuple[tuple[str, str], tuple[str, str]], int] = defaultdict(int)
        for user, host, source, target, count, _, _ in rows:
            chain = [("address", source), ("user", user), ("host", host), ("address", target)]
            present = [item for item in chain if item[1]]
            for item in set(present):
                nodes[item] += int(count)
            for left, right in pairwise(present):
                if left != right:
                    edges[(left, right)] += int(count)
        kept = dict(sorted(nodes.items(), key=lambda x: -x[1])[:40])
        return {
            "nodes": [{"kind": k, "name": n, "events": c} for (k, n), c in kept.items()],
            "edges": [
                {"from": {"kind": a[0], "name": a[1]}, "to": {"kind": b[0], "name": b[1]},
                 "events": c}
                for (a, b), c in sorted(edges.items(), key=lambda x: -x[1])
                if a in kept and b in kept
            ][:80],
            "is_complete": len(rows) < limit and len(nodes) <= 40,
        }  # fmt: skip

    def timeline(self, query: str, time_range: TimeRange, limit: int = 300) -> list[dict[str, Any]]:
        """Single events in the order of time, from every source."""
        where, params = self.logs.where(query, time_range)
        return self.db.query(
            "SELECT e.event_id AS event_id, e.timestamp AS timestamp, "
            "e.source_name AS source_name, "
            "e.source_type AS source_type, e.action AS action, e.outcome AS outcome, "
            "e.severity AS severity, e.host AS host, e.user AS user, e.src_ip AS src_ip, "
            f"e.message AS message FROM {self.logs.table} WHERE {where} "
            f"ORDER BY e.timestamp, e.event_id LIMIT {int(limit)}", params,
        ).dicts()  # fmt: skip
