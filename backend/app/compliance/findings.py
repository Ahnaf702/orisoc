"""What is wrong, who repairs it, and who confirmed that it is right again.

The same issue in the same scope is one finding for as long as it is open. Everything that happened to
it is written to a table that cannot be changed. It is closed by somebody who did not repair it, and a
closed one can be opened again.
"""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from app.compliance.packs import ControlDefinition
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.siem.delivery import DeliveryService

Severity = Literal["low", "medium", "high", "critical"]


class FindingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=5, max_length=300)
    severity: Severity
    expected: str = Field(min_length=5, max_length=4000)
    actual: str = Field(min_length=5, max_length=4000)
    cause: str = Field(default="", max_length=4000)
    impact: str = Field(default="", max_length=4000)
    owner: str = Field(default="", max_length=254)
    due_at: datetime | None = None
    control: str = Field(default="", max_length=10)
    scope: str = Field(default="", max_length=120)
    audit_id: UUID | None = None
    evidence: list[dict[str, str]] = Field(default_factory=list, max_length=50)


class FindingUpdate(BaseModel):
    """Only what is given changes."""

    model_config = ConfigDict(extra="forbid")
    severity: Severity | None = None
    cause: str | None = Field(default=None, max_length=4000)
    impact: str | None = Field(default=None, max_length=4000)
    response: str | None = Field(default=None, max_length=4000)  # of the management
    action: str | None = Field(default=None, max_length=4000)
    residual: str | None = Field(default=None, max_length=4000)
    owner: str | None = Field(default=None, max_length=254)
    due_at: datetime | None = None
    status: Literal["working", "retest"] | None = None
    note: str = Field(default="", max_length=4000)


class Retest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    passed: bool
    note: str = Field(min_length=10, max_length=4000)
    evidence: list[dict[str, str]] = Field(default_factory=list, max_length=50)


class FindingService:
    def __init__(
        self,
        pg: Postgres,
        delivery: DeliveryService,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.pg, self.delivery, self._clock = pg, delivery, clock

    # --- from the measurements ------------------------------------------------------------------------

    def follow(self, control: ControlDefinition, result: dict[str, Any]) -> dict[str, Any] | None:
        """A failure opens one finding or adds to it. A pass asks for somebody who confirms the repair."""
        scope, now = result["scope"], self._clock()
        open_ = self.pg.one(
            "SELECT * FROM findings WHERE issue = %s AND scope = %s AND status <> 'closed'",
            [control.id, scope],
        )
        evidence = [{"kind": "control_result", "reference": str(result["id"])}]
        if result["state"] != "failed":
            if open_ and result["state"] == "passed" and open_["status"] != "retest":
                self._change(
                    open_,
                    {"status": "retest"},
                    "measured_passed",
                    "platform",
                    {"result": str(result["id"])},
                )
            return None
        if open_:
            values: dict[str, Any] = {
                "seen": open_["seen"] + 1,
                "last_seen": now,
                "actual": result["summary"],
            }
            if open_["status"] == "retest":
                values["status"] = "working"
                return self._change(
                    open_, values, "failed_again", "platform", {"result": str(result["id"])}
                )
            self.pg.run("UPDATE findings SET seen = %(seen)s, last_seen = %(last_seen)s, actual = %(actual)s WHERE id = %(id)s",
                        {**values, "id": open_["id"]})  # fmt: skip
            return None
        closed = self.pg.one("SELECT * FROM findings WHERE issue = %s AND scope = %s AND status = 'closed' AND closed_at > %s "
                             "ORDER BY closed_at DESC LIMIT 1", [control.id, scope, now - timedelta(days=30)])  # fmt: skip
        if closed:  # it came back soon, so the repair did not last
            return self._reopen(closed, "platform", f"It failed again: {result['summary']}")
        where = f" ({scope})" if scope else ""
        made = self._create({
            "origin": "control", "issue": control.id, "control": control.id, "scope": scope, "audit_id": None,
            "title": f"{control.title}: not the case{where}"[:300], "severity": "high" if control.critical else "medium",
            "expected": f"{control.test} At least {control.target:g} is asked for.", "actual": result["summary"], "cause": "",
            "impact": control.risk, "owner": "", "due_at": now + timedelta(days=control.fix_days), "evidence": evidence,
            "created_by": "platform"})  # fmt: skip
        self.delivery.queue("case", f"finding:{made['id']}", f"[{made['severity']}] Finding {made['number']}: {made['title']}",
                            f"{made['actual']}\n\nIt should be repaired until {made['due_at']:%d %b %Y}.", link="/findings",
                            severity=made["severity"])  # fmt: skip
        return made

    def _create(self, values: dict[str, Any]) -> dict[str, Any]:
        with self.pg.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext('findings ' || current_tenant()))")
            row = c.execute(
                "INSERT INTO findings (number, origin, issue, control, scope, audit_id, title, severity, expected, actual, cause, "
                "impact, owner, due_at, evidence, created_by) SELECT coalesce(max(number), 0) + 1, %(origin)s, %(issue)s, %(control)s, "
                "%(scope)s, %(audit_id)s, %(title)s, %(severity)s, %(expected)s, %(actual)s, %(cause)s, %(impact)s, %(owner)s, "
                "%(due_at)s, %(evidence)s, %(created_by)s FROM findings ON CONFLICT DO NOTHING RETURNING *",
                {**values, "evidence": Jsonb(values["evidence"])}).fetchone()  # fmt: skip
            if row is None:
                raise ConflictError("This issue has an open finding already.")
            self._log(
                c,
                row["id"],
                "opened",
                values["created_by"],
                {"title": values["title"], "actual": values["actual"]},
            )
        return _plain(row)

    def create(self, data: FindingInput, actor: str) -> dict[str, Any]:
        origin = "audit" if data.audit_id else "person"
        return self._create({**data.model_dump(), "origin": origin, "issue": f"{origin}:{data.audit_id or ''}:{data.title.lower()}"[:400],
                             "created_by": actor})  # fmt: skip

    # --- work ------------------------------------------------------------------------------------------

    def _row(self, finding_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM findings WHERE id = %s", [finding_id])
        if row is None:
            raise NotFoundError("This finding does not exist.")
        return dict(row)

    def _change(
        self,
        row: dict[str, Any],
        values: dict[str, Any],
        step: str,
        actor: str,
        more: dict[str, Any],
    ) -> dict[str, Any]:
        sets = ", ".join(f"{k} = %({k})s" for k in values)  # names of columns from this file only
        before = {k: row[k] for k in values if row[k] != values[k]}
        with self.pg.tx() as c:
            new = c.execute(f"UPDATE findings SET {sets} WHERE id = %(id)s AND status = %(was)s RETURNING *",
                            {**values, "id": row["id"], "was": row["status"]}).fetchone()  # fmt: skip
            if new is None:
                raise ConflictError("Somebody changed this finding in the meantime. Load it again.")
            self._log(
                c,
                row["id"],
                step,
                actor,
                {"before": before, "after": {k: values[k] for k in before}, **more},
            )
        return _plain(new)

    def update(self, finding_id: UUID, data: FindingUpdate, actor: str) -> dict[str, Any]:
        row = self._row(finding_id)
        if row["status"] == "closed":
            raise ConflictError("This finding is closed. Open it again first.")
        values = {k: v for k, v in data.model_dump(exclude={"note"}).items() if v is not None}
        if values.get("status") == "retest" and not (values.get("action") or row["action"]).strip():
            raise BadRequestError("Say what was done before you ask for the retest.")
        if not values and not data.note.strip():
            raise BadRequestError("Nothing was changed.")
        if not values:
            with self.pg.tx() as c:
                self._log(c, finding_id, "note", actor, {"note": data.note})
            return self.get(finding_id)
        return self._change(
            row, values, "updated", actor, {"note": data.note} if data.note.strip() else {}
        )

    def retest(
        self, finding_id: UUID, data: Retest, actor: str, *, same_person: Callable[[str], bool]
    ) -> dict[str, Any]:
        """Somebody who neither owns nor repaired it says whether it is right now."""
        row = self._row(finding_id)
        if row["status"] != "retest":
            raise ConflictError("Nobody asked for a retest yet.")
        workers = {e["actor"] for e in self.history(finding_id) if e["step"] == "updated"} | {
            row["owner"]
        }
        if actor in workers or any(same_person(w) for w in workers if w):
            raise ForbiddenError("Somebody who did not work on it has to confirm the repair.")
        more = {"note": data.note, "evidence": data.evidence, "passed": data.passed}
        if not data.passed:
            return self._change(row, {"status": "working"}, "retest_failed", actor, more)
        return self._change(
            row,
            {"status": "closed", "closed_by": actor, "closed_at": self._clock()},
            "closed",
            actor,
            more,
        )

    def reopen(self, finding_id: UUID, why: str, actor: str) -> dict[str, Any]:
        row = self._row(finding_id)
        if row["status"] != "closed":
            raise ConflictError("This finding is open.")
        return self._reopen(row, actor, why)

    def _reopen(self, row: dict[str, Any], actor: str, why: str) -> dict[str, Any]:
        """What was written when it was closed stays in the history."""
        return self._change(row, {"status": "open", "closed_by": "", "closed_at": None, "reopened": row["reopened"] + 1,
                                  "last_seen": self._clock(), "told_at": None}, "reopened", actor,
                            {"why": why, "was_closed_by": row["closed_by"]})  # fmt: skip

    @staticmethod
    def _log(c: Any, finding_id: UUID, step: str, actor: str, details: dict[str, Any]) -> None:
        c.execute("INSERT INTO finding_events (finding_id, step, actor, details) VALUES (%s, %s, %s, %s)",
                  [finding_id, step, actor, Jsonb(json.loads(json.dumps(details, default=str)))])  # fmt: skip

    # --- reading --------------------------------------------------------------------------------------

    def get(self, finding_id: UUID) -> dict[str, Any]:
        return {**_plain(self._row(finding_id)), "history": self.history(finding_id)}

    def history(self, finding_id: UUID) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all("SELECT ts, step, actor, details FROM finding_events WHERE finding_id = %s ORDER BY id",
                                             [finding_id])]  # fmt: skip

    def all(self, status: str = "", audit_id: UUID | None = None) -> list[dict[str, Any]]:
        return [_plain(r) for r in self.pg.all(
            "SELECT *, status <> 'closed' AND due_at < %(n)s AS is_late FROM findings WHERE (%(s)s = '' OR (%(s)s = 'open' AND "
            "status <> 'closed') OR status = %(s)s) AND (%(a)s::uuid IS NULL OR audit_id = %(a)s) ORDER BY status = 'closed', "
            "array_position(ARRAY['critical', 'high', 'medium', 'low'], severity), number DESC LIMIT 2000",
            {"s": status, "a": audit_id, "n": self._clock()})]  # fmt: skip

    def open_by_control(self) -> dict[tuple[str, str], int]:
        return {(r["control"], r["scope"]): r["n"] for r in self.pg.all(
            "SELECT control, scope, count(*) AS n FROM findings WHERE status <> 'closed' AND control <> '' GROUP BY control, scope")}  # fmt: skip

    def tell_late(self, now: datetime) -> int:
        """Once for each finding that is late, and again after a week."""
        rows = self.pg.all("UPDATE findings SET told_at = %(n)s WHERE status <> 'closed' AND due_at < %(n)s AND (told_at IS NULL OR "
                           "told_at < %(w)s) RETURNING *", {"n": now, "w": now - timedelta(days=7)})  # fmt: skip
        for row in rows:
            self.delivery.queue("case", f"finding_late:{row['id']}:{now:%G-%V}", f"Finding {row['number']} is late: {row['title']}",
                                f"It should have been repaired until {row['due_at']:%d %b %Y}. Owner: {row['owner'] or 'nobody'}.",
                                link="/findings", severity=row["severity"], owner=row["owner"])  # fmt: skip
        return len(rows)


def _plain(row: dict[str, Any] | None) -> dict[str, Any]:
    return {k: v for k, v in (row or {}).items() if k not in ("tenant", "issue")}
