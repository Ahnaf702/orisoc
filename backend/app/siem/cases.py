"""Cases: the work on an incident, from the first alert to the report."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.config import Severity
from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.siem.alerts import Alert, AlertService, AlertUpdate, counted
from app.siem.logs import LogSearchService
from app.siem.schema import SEVERITIES

CaseStatus = Literal["open", "investigating", "contained", "closed"]
Resolution = Literal["true_positive", "false_positive", "benign", "duplicate", "inconclusive"]
LEVELS = {1: "tier 1", 2: "tier 2", 3: "incident management"}
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=200)]


class CaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Title
    description: str = Field(default="", max_length=10_000)
    severity: Severity | None = None  # the highest of its alerts
    assignee: str = Field(default="", max_length=254)
    alert_ids: list[UUID] = Field(default_factory=list, max_length=200)
    compartment: str = Field(default="", max_length=120)  # who is not in it cannot see the case


class CaseUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Title | None = None
    description: str | None = Field(default=None, max_length=10_000)
    severity: Severity | None = None
    status: CaseStatus | None = None
    assignee: str | None = Field(default=None, max_length=254)
    escalation: int | None = Field(default=None, ge=1, le=3)
    resolution: Resolution | None = None
    closing_note: str | None = Field(default=None, max_length=10_000)
    note: str = Field(default="", max_length=10_000)
    compartment: str | None = Field(default=None, max_length=120)
    for_desk: bool = False  # the note goes to the ticket of the case too


class Case(BaseModel):
    id: UUID
    number: int
    title: str
    description: str
    severity: Severity
    status: CaseStatus
    escalation: int
    assignee: str
    risk_score: int
    mitre: list[str]
    resolution: str
    closing_note: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None
    compartment: str = ""
    acknowledged_at: datetime | None = None
    triaged_at: datetime | None = None
    contained_at: datetime | None = None
    recovered_at: datetime | None = None
    alert_count: int = 0
    evidence_count: int = 0


class EvidenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["event", "indicator", "link", "text"]
    title: str = Field(default="", max_length=300)
    event_id: UUID | None = None
    timestamp: datetime | None = None
    value: str = Field(default="", max_length=20_000)


class CasePage(BaseModel):
    cases: list[Case]
    total: int
    page: int
    page_size: int
    by_status: dict[str, int]


_COLUMNS = ", ".join(f"c.{f}" for f in Case.model_fields if not f.endswith("_count"))
_SELECT = (
    f"SELECT {_COLUMNS}, (SELECT count(*) FROM case_alerts a WHERE a.case_id = c.id) AS "
    "alert_count, (SELECT count(*) FROM case_evidence e WHERE e.case_id = c.id) AS evidence_count "
    "FROM cases c"
)


def _milestones(row: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
    """The first time that something happened to a case. Later changes do not move it."""
    now, found = datetime.now(UTC), {}
    if not row["acknowledged_at"] and (values.get("assignee") or values.get("status")):
        found["acknowledged_at"] = now
    if not row["contained_at"] and values.get("status") == "contained":
        found["contained_at"] = now
    return found


class CaseService:
    def __init__(self, pg: Postgres, alerts: AlertService, logs: LogSearchService) -> None:
        self.pg = pg
        self.alerts = alerts
        self.logs = logs

    # --- reading ---

    def page(
        self, *, status: list[str] | None = None, severity: list[str] | None = None,
        assignee: str = "", search: str = "", page: int = 1, page_size: int = 50,
    ) -> CasePage:  # fmt: skip
        where, params = ["true"], dict[str, Any]()
        if status:
            where.append("c.status = ANY(%(status)s)")
            params["status"] = status
        if severity:
            where.append("c.severity = ANY(%(severity)s)")
            params["severity"] = severity
        if assignee:
            where.append("c.assignee = %(assignee)s")
            params["assignee"] = "" if assignee == "nobody" else assignee
        if search:
            where.append(
                "(position(lower(%(s)s) in lower(c.title || ' ' || c.description)) > 0 "
                "OR c.number::text = ltrim(%(s)s, '#'))"
            )
            params["s"] = search
        clause = " AND ".join(where)
        rows = self.pg.all(
            f"{_SELECT} WHERE {clause} ORDER BY c.status = 'closed', c.updated_at DESC "
            "LIMIT %(limit)s OFFSET %(offset)s",
            {**params, "limit": page_size, "offset": (page - 1) * page_size},
        )
        total = self.pg.one(f"SELECT count(*) AS n FROM cases c WHERE {clause}", params)
        counts = self.pg.all("SELECT status, count(*) AS n FROM cases GROUP BY status")
        return CasePage(cases=[Case(**r) for r in rows], total=total["n"] if total else 0,
                        page=page, page_size=page_size,
                        by_status={r["status"]: r["n"] for r in counts})  # fmt: skip

    def get(self, case_id: UUID) -> Case:
        row = self.pg.one(f"{_SELECT} WHERE c.id = %s", [case_id])
        if row is None:
            raise NotFoundError("This case does not exist.")
        return Case(**row)

    def open_by_severity(self) -> dict[str, int]:
        rows = self.pg.all(
            "SELECT severity, count(*) AS n FROM cases WHERE status <> 'closed' GROUP BY severity"
        )
        return {r["severity"]: int(r["n"]) for r in rows}

    def alerts_of(self, case_id: UUID) -> list[Alert]:
        rows = self.pg.all("SELECT alert_id FROM case_alerts WHERE case_id = %s", [case_id])
        return self.alerts.many([r["alert_id"] for r in rows])

    def detail(self, case_id: UUID) -> dict[str, Any]:
        case = self.get(case_id)
        alerts = self.alerts_of(case_id)
        evidence = self.pg.all(
            "SELECT id, kind, title, ref, happened_at, content, sha256, added_by, added_at "
            "FROM case_evidence WHERE case_id = %s ORDER BY added_at, id", [case_id]
        )  # fmt: skip
        activity = self.pg.all(
            "SELECT id, ts, kind, actor, text, data FROM case_activity WHERE case_id = %s "
            "ORDER BY id", [case_id]
        )  # fmt: skip
        actions = self.pg.all(
            "SELECT id, kind, target, mode, status, requested_by, requested_at "
            "FROM response_actions WHERE case_id = %s ORDER BY requested_at", [case_id]
        )  # fmt: skip
        return {"case": case, "alerts": alerts, "evidence": evidence, "activity": activity,
                "actions": actions, "timeline": self.timeline(alerts, evidence)}  # fmt: skip

    def for_alert(self, alert_id: UUID) -> Case | None:
        row = self.pg.one(
            f"{_SELECT} JOIN case_alerts x ON x.case_id = c.id WHERE x.alert_id = %s", [alert_id]
        )
        return Case(**row) if row else None

    @staticmethod
    def timeline(alerts: list[Alert], evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """What the attacker did, in the order in which it happened."""
        entries: list[dict[str, Any]] = [
            {"at": a.first_seen, "until": a.last_seen, "kind": "alert", "title": a.title,
             "severity": a.severity, "mitre": a.mitre, "ref": str(a.id), "count": a.event_count}
            for a in alerts
        ]  # fmt: skip
        entries += [
            {"at": e["happened_at"], "until": e["happened_at"], "kind": "evidence",
             "title": e["title"], "severity": e["content"].get("severity", "informational"),
             "mitre": [], "ref": e["ref"], "count": 1}
            for e in evidence if e["happened_at"]
        ]  # fmt: skip
        return sorted(entries, key=lambda x: (x["at"], x["title"]))

    # --- writing ---

    def create(self, data: CaseInput, actor: str) -> Case:
        alerts = self._known_alerts(data.alert_ids)
        severity = data.severity or max(
            (a.severity for a in alerts), key=SEVERITIES.index, default="medium"
        )
        with self.pg.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext('case ' || current_tenant()))")
            row = c.execute(
                "INSERT INTO cases (number, title, description, severity, assignee, created_by) "
                "VALUES (next_case_number(), %(title)s, %(description)s, %(severity)s, "
                "%(assignee)s, %(actor)s) RETURNING id",
                {"title": data.title, "description": data.description, "severity": severity,
                 "assignee": data.assignee, "actor": actor},
            ).fetchone()  # fmt: skip
            assert row is not None  # noqa: S101  # INSERT ... RETURNING returns its row
            case_id: UUID = row["id"]
            if data.compartment:
                c.execute(
                    "UPDATE cases SET compartment = %s WHERE id = %s", [data.compartment, case_id]
                )
            if data.assignee:
                c.execute("UPDATE cases SET acknowledged_at = created_at WHERE id = %s", [case_id])
            self._log(c, case_id, "created", actor, f"Opened with {counted(len(alerts), 'alert')}")
            self._attach(c, case_id, alerts, actor)
        self._follow_alerts(alerts, actor, data.assignee)
        return self.get(case_id)

    def _known_alerts(self, ids: list[UUID]) -> list[Alert]:
        found = self.alerts.many(ids)
        if len(found) != len(set(ids)):
            raise NotFoundError("One of these alerts does not exist.")
        return found

    def _attach(self, c: Any, case_id: UUID, alerts: list[Alert], actor: str) -> None:
        for alert in alerts:
            taken = c.execute(
                "SELECT c.number, c.id FROM case_alerts a JOIN cases c ON c.id = a.case_id "
                "WHERE a.alert_id = %s", [alert.id]
            ).fetchone()  # fmt: skip
            if taken and taken["id"] != case_id:
                raise ConflictError(f"The alert {alert.title} belongs to case #{taken['number']}.")
            if taken:
                continue
            c.execute("INSERT INTO case_alerts (case_id, alert_id, added_by) VALUES (%s, %s, %s)",
                      [case_id, alert.id, actor])  # fmt: skip
            self._log(c, case_id, "alert", actor, alert.title, {"alert_id": str(alert.id)})
        if alerts:
            c.execute(
                "UPDATE cases SET risk_score = greatest(risk_score, %(risk)s), updated_at = now(), "
                "mitre = ARRAY(SELECT DISTINCT m FROM unnest(mitre || %(mitre)s::text[]) m "
                "ORDER BY m) WHERE id = %(id)s",
                {"risk": max(a.risk_score for a in alerts), "id": case_id,
                 "mitre": [m for a in alerts for m in a.mitre]},
            )  # fmt: skip

    def _follow_alerts(self, alerts: list[Alert], actor: str, assignee: str) -> None:
        """An alert in a case is being worked on."""
        for alert in alerts:
            if alert.status == "new":
                change = AlertUpdate(status="investigating", assignee=assignee or None)
                self.alerts.update(alert.id, change, actor)

    def add_alerts(self, case_id: UUID, ids: list[UUID], actor: str) -> Case:
        alerts = self._known_alerts(ids)
        with self.pg.tx() as c:
            case = self._locked(c, case_id)
            self._attach(c, case_id, alerts, actor)
        self._follow_alerts(alerts, actor, case["assignee"])
        return self.get(case_id)

    def remove_alert(self, case_id: UUID, alert_id: UUID, actor: str) -> None:
        with self.pg.tx() as c:
            self._locked(c, case_id)
            if not c.execute("DELETE FROM case_alerts WHERE case_id = %s AND alert_id = %s",
                             [case_id, alert_id]).rowcount:  # fmt: skip
                raise NotFoundError("This alert is not in the case.")
            self._log(c, case_id, "alert_removed", actor, "", {"alert_id": str(alert_id)})

    @staticmethod
    def _row(c: Any, case_id: UUID) -> dict[str, Any]:
        row = c.execute("SELECT * FROM cases WHERE id = %s FOR UPDATE", [case_id]).fetchone()
        if row is None:
            raise NotFoundError("This case does not exist.")
        return dict(row)

    def _locked(self, c: Any, case_id: UUID) -> dict[str, Any]:
        row = self._row(c, case_id)
        if row["status"] == "closed":
            raise ConflictError("This case is closed. Open it again to change it.")
        return row

    def update(self, case_id: UUID, change: CaseUpdate, actor: str) -> Case:
        values = change.model_dump(exclude_none=True, exclude={"note", "for_desk"})
        with self.pg.tx() as c:
            row = self._row(c, case_id)
            values = {k: v for k, v in values.items() if row[k] != v}
            status = values.get("status")
            if row["status"] == "closed" and status is None and values:
                raise ConflictError("This case is closed. Open it again to change it.")
            if status == "closed":
                if not (values.get("resolution") or row["resolution"]):
                    raise BadRequestError("Choose a result before you close the case.")
                if not (values.get("closing_note") or row["closing_note"]).strip():
                    raise BadRequestError("Write a closing note before you close the case.")
                values["closed_at"] = datetime.now(UTC)
            elif status and row["status"] == "closed":
                values |= {"closed_at": None, "resolution": ""}
                # The time in which it was closed does not count for the service levels.
                c.execute(
                    "INSERT INTO case_pauses (case_id, reason, started_at, started_by, ended_at, "
                    "ended_by) VALUES (%s, 'The case was closed', %s, %s, now(), %s)",
                    [case_id, row["closed_at"], actor, actor],
                )
            if not values and not change.note.strip():
                raise BadRequestError("Nothing was changed.")
            values |= _milestones(row, values)
            sets = ", ".join(f"{name} = %({name})s" for name in values)
            c.execute(f"UPDATE cases SET {sets}{', ' if sets else ''}updated_at = now() "
                      "WHERE id = %(id)s", {**values, "id": case_id})  # fmt: skip
            for name in ("title", "severity", "status", "assignee", "resolution", "compartment"):
                if values.get(name) is not None and name in values:
                    before, after = row[name] or "nothing", values[name] or "nobody"
                    self._log(c, case_id, name, actor, f"{before} to {after}")
            if "description" in values:
                self._log(c, case_id, "description", actor, "Changed the description")
            if "escalation" in values:
                before, after = LEVELS[row["escalation"]], LEVELS[values["escalation"]]
                self._log(c, case_id, "escalation", actor, f"{before} to {after}")
            if status == "closed":
                c.execute("UPDATE case_pauses SET ended_at = now(), ended_by = %s WHERE "
                          "case_id = %s AND ended_at IS NULL", [actor, case_id])  # fmt: skip
                self._log(c, case_id, "closed", actor, values.get("closing_note") or "")
            if change.note.strip():
                self._log(
                    c, case_id, "note", actor, change.note.strip(), {"for_desk": change.for_desk}
                )
        if status == "closed":
            self._close_alerts(case_id, values.get("resolution") or row["resolution"], actor)
        return self.get(case_id)

    def escalate(self, case_id: UUID, actor: str) -> str:
        case = self.get(case_id)
        if case.escalation == 3:
            return "The case is at the highest level already."
        self.update(case_id, CaseUpdate(escalation=case.escalation + 1), actor)
        return f"Escalated to {LEVELS[case.escalation + 1]}."

    def _close_alerts(self, case_id: UUID, resolution: str, actor: str) -> None:
        final: Literal["resolved", "false_positive"] = (
            "false_positive" if resolution == "false_positive" else "resolved"
        )
        for alert in self.alerts_of(case_id):
            if alert.closed_at is None:
                self.alerts.update(alert.id, AlertUpdate(status=final), actor)

    def add_evidence(self, case_id: UUID, data: EvidenceInput, actor: str) -> dict[str, Any]:
        title, ref, happened_at = data.title.strip(), "", None
        if data.kind == "event":
            if data.event_id is None:
                raise BadRequestError("Name the event.")
            event = self.logs.get(data.event_id, data.timestamp)
            content = {k: v for k, v in event.items() if v not in ("", 0, {}, None)}
            title = title or event["message"][:300] or "Event"
            ref, happened_at = str(data.event_id), event["timestamp"]
        else:
            if not data.value.strip():
                raise BadRequestError("The evidence is empty.")
            if data.kind == "link" and not data.value.startswith(("https://", "http://")):
                raise BadRequestError("A link starts with https:// or http://.")
            content = {"value": data.value}
            title = title or data.value[:300]
            ref = data.value[:500] if data.kind == "indicator" else ""
        text = json.dumps(content, sort_keys=True, default=str, ensure_ascii=False)
        digest = hashlib.sha256(text.encode()).hexdigest()
        with self.pg.tx() as c:
            self._locked(c, case_id)
            row = c.execute(
                "INSERT INTO case_evidence (case_id, kind, title, ref, happened_at, content, "
                "sha256, added_by) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s) "
                "RETURNING id, kind, title, ref, happened_at, content, sha256, added_by, added_at",
                [case_id, data.kind, title, ref, happened_at, text, digest, actor],
            ).fetchone()
            c.execute("UPDATE cases SET updated_at = now() WHERE id = %s", [case_id])
            self._log(c, case_id, "evidence", actor, title, {"sha256": digest, "kind": data.kind})
        return dict(row or {})

    def record(
        self, case_id: UUID, kind: str, actor: str, text: str, data: dict[str, Any] | None = None
    ) -> None:
        """For other parts of the platform, such as response actions and summaries."""
        with self.pg.tx() as c:
            self._log(c, case_id, kind, actor, text, data)
            c.execute("UPDATE cases SET updated_at = now() WHERE id = %s", [case_id])

    @staticmethod
    def _log(c: Any, case_id: UUID, kind: str, actor: str, text: str,
             data: dict[str, Any] | None = None) -> None:  # fmt: skip
        c.execute(
            "INSERT INTO case_activity (case_id, kind, actor, text, data) "
            "VALUES (%s, %s, %s, %s, %s)",
            [case_id, kind, actor, text,
             Json(data or {}, dumps=lambda v: json.dumps(v, default=str))],
        )  # fmt: skip
