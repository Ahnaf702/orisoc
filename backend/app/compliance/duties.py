"""Duties to tell an authority about an incident, and restricted referrals.

OriSOC opens a duty when a case fits an approved obligation, counts the time, and keeps what people
decided. It never sends anything to an authority: a person sends the message and enters the receipt.
A deadline that passes without one is shown as missed and told to the people who answer for it.
"""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from app.compliance.obligations import ObligationService
from app.core.errors import ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.siem.delivery import DeliveryService
from app.siem.schema import SEVERITIES

CLOCKS = {"occurred": "the first event of the incident", "aware": "the time at which the case was opened",
          "classified": "the time at which somebody assessed the incident"}  # fmt: skip


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_needed: bool
    why: str = Field(min_length=20, max_length=4000)


class Draft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=20, max_length=20_000)


class Receipt(BaseModel):
    """What the authority answered. A person enters it."""

    model_config = ConfigDict(extra="forbid")
    reference: str = Field(min_length=3, max_length=300)
    sent_at: datetime


class ReferralInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["fraud", "aml", "privacy", "personnel", "legal"]
    title: str = Field(min_length=5, max_length=300)
    facts: str = Field(min_length=20, max_length=20_000)
    case_id: UUID | None = None
    alert_ids: list[UUID] = Field(default_factory=list, max_length=100)
    assigned_to: str = Field(default="", max_length=254)


class ReferralDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["assessing", "reported", "no_action", "closed"]
    decision: str = Field(min_length=10, max_length=4000)


class DutyService:
    def __init__(self, pg: Postgres, obligations: ObligationService, delivery: DeliveryService,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:  # fmt: skip
        self.pg, self.obligations, self.delivery, self._clock = pg, obligations, delivery, clock

    # --- duties ---------------------------------------------------------------------------------------

    def open_for(self, case_id: UUID, actor: str) -> list[dict[str, Any]]:
        """Each step of each approved duty that fits the severity of the case. Twice gives nothing new."""
        case = self.pg.one("SELECT * FROM cases WHERE id = %s", [case_id])
        if case is None:
            raise NotFoundError("This case does not exist.")
        made = []
        for record in self.obligations.valid():
            for clause in record.data.all_clauses():
                duty = clause.duty
                if duty is None or not record.data.is_asked(clause):
                    continue
                if SEVERITIES.index(case["severity"]) < SEVERITIES.index(duty.severity):
                    continue
                start, why = self._start(case, duty.clock)
                choice = record.data.clauses.get(clause.id)
                for stage, hours in ((choice.hours if choice else None) or duty.stages).items():
                    row = self.pg.one(
                        "INSERT INTO notification_duties (case_id, obligation, obligation_version, clause, stage, recipient, clock_from, "
                        "clock_why, deadline, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING *",
                        [case_id, record.id, record.version, f"{record.data.content.name}, {clause.id}", stage, duty.recipient, start, why,
                         start + timedelta(hours=hours), actor])  # fmt: skip
                    if row:
                        self._log(
                            row["id"], "opened", actor, {"deadline": row["deadline"], "from": why}
                        )
                        made.append(_plain(row))
        return made

    def _start(self, case: dict[str, Any], clock: str) -> tuple[datetime, str]:
        if clock == "occurred":
            row = self.pg.one(
                "SELECT min(happened_at) AS at FROM case_evidence WHERE case_id = %s", [case["id"]]
            )
            if row and row["at"]:
                return row["at"], CLOCKS["occurred"]
            return case[
                "created_at"
            ], "the opening of the case, because no evidence says when it began"
        if clock == "classified" and case["triaged_at"]:
            return case["triaged_at"], CLOCKS["classified"]
        if clock == "classified":
            return case["created_at"], "the opening of the case, because nobody assessed it yet"
        return case["created_at"], CLOCKS["aware"]

    def follow(self) -> dict[str, int]:
        """Opens duties for new cases, warns before a deadline, and marks those that passed."""
        now, told, missed = self._clock(), 0, 0
        for case in self.pg.all("SELECT id FROM cases WHERE status <> 'closed' AND severity IN ('high', 'critical') AND created_at > %s",
                                [now - timedelta(days=60)]):  # fmt: skip
            self.open_for(case["id"], "platform")
        rows = self.pg.all("SELECT d.*, c.number AS case_number FROM notification_duties d JOIN cases c ON c.id = d.case_id WHERE d.status "
                           "IN ('assessing', 'preparing', 'approved')")  # fmt: skip
        for row in rows:
            left = row["deadline"] - now
            whole = row["deadline"] - row["clock_from"]
            if left <= timedelta(0):
                if self.pg.run("UPDATE notification_duties SET status = 'missed', told_at = %s WHERE id = %s AND status = %s",
                               [now, row["id"], row["status"]]):  # fmt: skip
                    self._log(row["id"], "missed", "platform", {"deadline": row["deadline"]})
                    self._tell(
                        row,
                        "missed",
                        f"The deadline passed at {row['deadline']:%d %b %Y, %H:%M} UTC without a receipt. Nothing was sent by OriSOC.",
                    )
                    missed += 1
            elif left < max(whole / 4, timedelta(hours=1)) and row["told_at"] is None:
                self.pg.run(
                    "UPDATE notification_duties SET told_at = %s WHERE id = %s", [now, row["id"]]
                )
                self._tell(
                    row,
                    "soon",
                    f"{left.total_seconds() / 3600:.1f} hours are left until {row['deadline']:%d %b %Y, %H:%M} UTC.",
                )
                told += 1
        return {"told": told, "missed": missed}

    def _tell(self, row: dict[str, Any], what: str, text: str) -> None:
        word = "missed" if what == "missed" else "ends soon"
        self.delivery.queue("case", f"duty:{row['id']}:{what}", f"Case #{row['case_number']}: the time to tell {row['recipient']} {word}",
                            f"{row['clause']}, {row['stage']} report. {text}", link=f"/cases/{row['case_id']}", severity="critical")  # fmt: skip

    def _row(self, duty_id: UUID, *states: str) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM notification_duties WHERE id = %s", [duty_id])
        if row is None:
            raise NotFoundError("This duty does not exist.")
        if states and row["status"] not in states:
            raise ConflictError(f"This duty is {row['status'].replace('_', ' ')}.")
        return dict(row)

    def _set(self, duty_id: UUID, was: str, step: str, actor: str, **values: Any) -> dict[str, Any]:
        sets = ", ".join(f"{k} = %({k})s" for k in values)  # names of columns from this file only
        row = self.pg.one(f"UPDATE notification_duties SET {sets} WHERE id = %(id)s AND status = %(was)s RETURNING *",
                          {**values, "id": duty_id, "was": was})  # fmt: skip
        if row is None:
            raise ConflictError("Somebody changed this duty in the meantime. Load it again.")
        self._log(duty_id, step, actor, {k: v for k, v in values.items() if k != "status"})
        return _plain(row)

    def assess(self, duty_id: UUID, data: Assessment, actor: str) -> dict[str, Any]:
        row = self._row(duty_id, "assessing", "missed", "preparing")
        late = row["status"] == "missed"
        status = ("missed" if late else "preparing") if data.is_needed else "not_needed"
        return self._set(duty_id, row["status"], "assessed", actor, status=status, assessment=data.why, assessed_by=actor,
                         assessed_at=self._clock())  # fmt: skip

    def draft(self, duty_id: UUID, data: Draft, actor: str) -> dict[str, Any]:
        row = self._row(duty_id, "preparing", "approved", "missed")
        status = "missed" if row["status"] == "missed" else "preparing"
        return self._set(duty_id, row["status"], "drafted", actor, draft=data.text, drafted_by=actor, approved_by="", approved_at=None,
                         status=status)  # fmt: skip

    def approve(self, duty_id: UUID, actor: str, *, is_same: bool) -> dict[str, Any]:
        row = self._row(duty_id, "preparing", "missed")
        if not row["draft"]:
            raise ConflictError("There is no text to approve.")
        if is_same or actor == row["drafted_by"]:
            raise ForbiddenError("Somebody else has to approve the text.")
        return self._set(duty_id, row["status"], "approved", actor, approved_by=actor, approved_at=self._clock(),
                         status="missed" if row["status"] == "missed" else "approved")  # fmt: skip

    def sent(self, duty_id: UUID, data: Receipt, actor: str) -> dict[str, Any]:
        """A person sent it somewhere else and enters the receipt. Without one it does not count as sent."""
        row = self._row(duty_id, "approved", "missed")
        if not row["approved_by"]:
            raise ConflictError("Nobody approved the text.")
        if data.sent_at > self._clock():
            raise ConflictError("The time of the receipt is in the future.")
        return self._set(
            duty_id,
            row["status"],
            "sent",
            actor,
            status="sent",
            receipt=data.reference,
            sent_by=actor,
            sent_at=data.sent_at,
        )

    def _log(self, duty_id: UUID, step: str, actor: str, details: dict[str, Any]) -> None:
        self.pg.run("INSERT INTO duty_events (duty_id, step, actor, details) VALUES (%s, %s, %s, %s)",
                    [duty_id, step, actor, Jsonb(json.loads(json.dumps(details, default=str)))])  # fmt: skip

    def all(self, case_id: UUID | None = None) -> list[dict[str, Any]]:
        now = self._clock()
        return [{**_plain(r), "hours_left": round((r["deadline"] - now).total_seconds() / 3600, 1),
                 "was_late": bool(r["sent_at"] and r["sent_at"] > r["deadline"])} for r in self.pg.all(
            "SELECT d.*, c.number AS case_number, c.title AS case_title FROM notification_duties d JOIN cases c ON c.id = d.case_id WHERE "
            "%(c)s::uuid IS NULL OR d.case_id = %(c)s ORDER BY d.status IN ('sent', 'not_needed'), d.deadline LIMIT 1000", {"c": case_id})]  # fmt: skip

    def history(self, duty_id: UUID) -> list[dict[str, Any]]:
        self._row(duty_id)
        return [
            dict(r)
            for r in self.pg.all(
                "SELECT ts, step, actor, details FROM duty_events WHERE duty_id = %s ORDER BY id",
                [duty_id],
            )
        ]

    # --- referrals ------------------------------------------------------------------------------------

    def refer(self, data: ReferralInput, actor: str) -> dict[str, Any]:
        row = self.pg.one("INSERT INTO referrals (kind, title, facts, case_id, alert_ids, assigned_to, created_by) VALUES "
                          "(%s, %s, %s, %s, %s, %s, %s) RETURNING *", [data.kind, data.title, data.facts, data.case_id, data.alert_ids,
                          data.assigned_to, actor])  # fmt: skip
        return _plain(row)

    def referrals(self) -> list[dict[str, Any]]:
        return [
            _plain(r)
            for r in self.pg.all("SELECT * FROM referrals ORDER BY created_at DESC LIMIT 1000")
        ]

    def decide_referral(
        self, referral_id: UUID, data: ReferralDecision, actor: str
    ) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM referrals WHERE id = %s", [referral_id])
        if row is None:
            raise NotFoundError("This referral does not exist.")
        if row["status"] == "closed":
            raise ConflictError("This referral is closed.")
        if actor == row["created_by"] and data.status in ("reported", "no_action"):
            raise ForbiddenError("Somebody else has to decide about your referral.")
        done = self._clock() if data.status != "assessing" else None
        return _plain(self.pg.one("UPDATE referrals SET status = %s, decision = %s, decided_by = %s, decided_at = coalesce(decided_at, %s) "
                                  "WHERE id = %s RETURNING *", [data.status, data.decision, actor, done, referral_id]))  # fmt: skip


def _plain(row: dict[str, Any] | None) -> dict[str, Any]:
    return {k: v for k, v in (row or {}).items() if k != "tenant"}
