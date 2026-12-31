"""How long cases may take, and how long they take.

Every case has the times of five steps. Only working time counts, unless a severity is worked on
around the clock, and time in which the case waits for somebody outside is left out.
"""

from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta
from typing import Any, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, available_timezones

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.config import Severity
from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.siem.delivery import DeliveryService
from app.siem.schema import SEVERITIES

Step = Literal["acknowledge", "triage", "contain", "recover", "close"]
State = Literal["done", "late", "running", "overdue", "paused", "no_target", "missing"]
COLUMN: dict[Step, str] = {
    "acknowledge": "acknowledged_at", "triage": "triaged_at", "contain": "contained_at",
    "recover": "recovered_at", "close": "closed_at",
}  # fmt: skip
WORDS: dict[Step, str] = {"acknowledge": "taken", "triage": "assessed", "contain": "contained",
                          "recover": "recovered", "close": "closed"}  # fmt: skip


class Calendar(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timezone: str = "UTC"
    days: list[int] = Field(default=[0, 1, 2, 3, 4], max_length=7)  # Monday is 0
    start: time = time(9)
    end: time = time(17)
    holidays: list[date] = Field(default_factory=list, max_length=400)

    @field_validator("timezone")
    @classmethod
    def _known(cls, value: str) -> str:
        if value not in available_timezones():
            raise ValueError(f"{value} is not a time zone such as Asia/Dhaka.")
        return value

    @model_validator(mode="after")
    def _order(self) -> "Calendar":
        if self.end <= self.start:
            raise ValueError("The working day has to end after it starts.")
        if not self.days or any(d not in range(7) for d in self.days):
            raise ValueError("Choose at least one working day, from 0 for Monday to 6.")
        return self


class Targets(BaseModel):
    """Minutes. 0 is no target."""

    model_config = ConfigDict(extra="forbid")
    acknowledge: int = Field(default=0, ge=0, le=525_600)
    triage: int = Field(default=0, ge=0, le=525_600)
    contain: int = Field(default=0, ge=0, le=525_600)
    recover: int = Field(default=0, ge=0, le=525_600)
    close: int = Field(default=0, ge=0, le=525_600)


class ServiceLevels(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_enabled: bool = False
    calendar: Calendar = Calendar()
    around_the_clock: list[Severity] = Field(default=["critical", "high"], max_length=5)
    targets: dict[Severity, Targets] = Field(default_factory=dict)


class Timer(BaseModel):
    step: Step
    target: int
    minutes: int | None  # that counted so far, or until the step
    state: State
    at: datetime | None


Pause = tuple[datetime, datetime | None]


def working_minutes(start: datetime, end: datetime, calendar: Calendar) -> float:
    zone = ZoneInfo(calendar.timezone)
    day, last = start.astimezone(zone).date(), end.astimezone(zone).date()
    total = 0.0
    while day <= last:
        if day.weekday() in calendar.days and day not in calendar.holidays:
            opens = datetime.combine(day, calendar.start, zone)
            closes = datetime.combine(day, calendar.end, zone)
            # Compared as moments, so a change of the clock in between is right.
            a = max(opens.astimezone(UTC), start.astimezone(UTC))
            b = min(closes.astimezone(UTC), end.astimezone(UTC))
            total += max(0.0, (b - a).total_seconds())
        day += timedelta(days=1)
    return total / 60


def counted_minutes(
    start: datetime, end: datetime, pauses: list[Pause], calendar: Calendar | None
) -> float:
    def between(a: datetime, b: datetime) -> float:
        if b <= a:
            return 0.0
        return working_minutes(a, b, calendar) if calendar else (b - a).total_seconds() / 60

    total, position = 0.0, start
    for a, b in sorted(pauses, key=lambda p: p[0]):
        total += between(position, min(a, end))
        position = max(position, b or end)
        if position >= end:
            return total
    return total + between(position, end)


def timers(
    case: dict[str, Any], pauses: list[Pause], levels: ServiceLevels, now: datetime
) -> list[Timer]:
    calendar = None if case["severity"] in levels.around_the_clock else levels.calendar
    targets = levels.targets.get(case["severity"], Targets())
    is_paused = any(end is None for _, end in pauses)
    found = []
    for step, column in COLUMN.items():
        target, at = getattr(targets, step), case[column]
        if at is None and case["closed_at"] is not None:
            # Nobody wrote it down, so it stays out of every average.
            found.append(Timer(step=step, target=target, minutes=None, state="missing", at=None))
            continue
        minutes = counted_minutes(case["created_at"], at or now, pauses, calendar)
        state: State
        if at:
            state = "late" if target and minutes > target else "done"
        elif is_paused:
            state = "paused"
        elif not target:
            state = "no_target"
        else:
            state = "overdue" if minutes > target else "running"
        found.append(Timer(step=step, target=target, minutes=int(minutes), state=state, at=at))
    return found


class ServiceLevelService:
    def __init__(self, pg: Postgres, delivery: DeliveryService) -> None:
        self.pg, self.delivery = pg, delivery

    def levels(self) -> ServiceLevels:
        row = self.pg.one("SELECT settings FROM service_levels")
        return ServiceLevels(**row["settings"]) if row else ServiceLevels()

    def save(self, data: ServiceLevels, actor: str) -> ServiceLevels:
        self.pg.run(
            "INSERT INTO service_levels (settings, updated_by) VALUES (%s, %s) "
            "ON CONFLICT (tenant) DO UPDATE SET settings = excluded.settings, "
            "updated_by = excluded.updated_by, updated_at = now()",
            [data.model_dump_json(), actor],
        )
        return data

    # --- one case ----------------------------------------------------------------------------

    def _pauses(self, ids: list[UUID]) -> dict[UUID, list[dict[str, Any]]]:
        rows = self.pg.all(
            "SELECT case_id, reason, started_at, started_by, ended_at, ended_by FROM case_pauses "
            "WHERE case_id = ANY(%s) ORDER BY started_at", [ids],
        )  # fmt: skip
        found: dict[UUID, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            found[row["case_id"]].append(row)
        return found

    def of_case(self, case_id: UUID, now: datetime | None = None) -> dict[str, Any]:
        case = self._case(case_id)
        pauses = self._pauses([case_id])[case_id]
        spans = [(p["started_at"], p["ended_at"]) for p in pauses]
        levels = self.levels()
        return {"is_enabled": levels.is_enabled, "pauses": pauses,
                "timers": timers(case, spans, levels, now or datetime.now(UTC))}  # fmt: skip

    def _case(self, case_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM cases WHERE id = %s", [case_id])
        if row is None:
            raise NotFoundError("This case does not exist.")
        return dict(row)

    def reach(
        self, case_id: UUID, step: Literal["triage", "contain", "recover"], actor: str
    ) -> None:
        """Somebody says that a step is done. The first time counts."""
        case = self._case(case_id)
        if case["closed_at"]:
            raise ConflictError("This case is closed. Open it again to change it.")
        column = COLUMN[step]
        if case[column]:
            raise ConflictError("This step was done before.")
        with self.pg.tx() as c:
            c.execute(
                f"UPDATE cases SET {column} = now(), "
                "acknowledged_at = coalesce(acknowledged_at, now()), updated_at = now() "
                "WHERE id = %s", [case_id],
            )  # fmt: skip
            self._log(c, case_id, "step", actor, f"The incident is {WORDS[step]}.")

    def pause(self, case_id: UUID, reason: str, actor: str) -> None:
        if self._case(case_id)["closed_at"]:
            raise ConflictError("This case is closed.")
        with self.pg.tx() as c:
            if c.execute(
                "INSERT INTO case_pauses (case_id, reason, started_by) VALUES (%s, %s, %s) "
                "ON CONFLICT DO NOTHING", [case_id, reason, actor],
            ).rowcount == 0:  # fmt: skip
                raise ConflictError("The case is paused already.")
            self._log(c, case_id, "pause", actor, reason)

    def resume(self, case_id: UUID, actor: str) -> None:
        self._case(case_id)
        with self.pg.tx() as c:
            if c.execute(
                "UPDATE case_pauses SET ended_at = now(), ended_by = %s "
                "WHERE case_id = %s AND ended_at IS NULL", [actor, case_id],
            ).rowcount == 0:  # fmt: skip
                raise ConflictError("The case is not paused.")
            self._log(c, case_id, "resume", actor, "The time counts again.")

    @staticmethod
    def _log(c: Any, case_id: UUID, kind: str, actor: str, text: str) -> None:
        c.execute("INSERT INTO case_activity (case_id, kind, actor, text) VALUES (%s, %s, %s, %s)",
                  [case_id, kind, actor, text])  # fmt: skip

    # --- all cases ---------------------------------------------------------------------------

    def tell_overdue(self, now: datetime | None = None) -> int:
        """One message for each step that is late, to whoever hears about cases."""
        now, levels, told = now or datetime.now(UTC), self.levels(), 0
        if not levels.is_enabled:
            return 0
        cases = self.pg.all("SELECT * FROM cases WHERE status <> 'closed'")
        pauses = self._pauses([c["id"] for c in cases])
        for case in cases:
            spans = [(p["started_at"], p["ended_at"]) for p in pauses[case["id"]]]
            for timer in timers(case, spans, levels, now):
                if timer.state != "overdue" or timer.step in case["overdue_told"]:
                    continue
                self.pg.run("UPDATE cases SET overdue_told = array_append(overdue_told, %s) "
                            "WHERE id = %s", [timer.step, case["id"]])  # fmt: skip
                who = case["assignee"] or "nobody"
                self.delivery.queue(
                    "case", f"overdue:{case['id']}:{timer.step}",
                    f"[{case['severity']}] Case #{case['number']} is late: not {WORDS[timer.step]}",
                    f"Case #{case['number']} should have been {WORDS[timer.step]} within "
                    f"{timer.target} minutes. {timer.minutes} have passed. Assigned to {who}.",
                    link=f"/cases/{case['id']}", severity=case["severity"], owner=case["assignee"],
                )  # fmt: skip
                told += 1
        return told

    def report(self, start: datetime, end: datetime) -> dict[str, Any]:
        """Cases that were opened in the period. Every figure says how many it is made of."""
        if end <= start:
            raise BadRequestError("The end has to be after the start.")
        levels, now = self.levels(), datetime.now(UTC)
        cases = self.pg.all(
            "SELECT * FROM cases WHERE created_at >= %s AND created_at < %s ORDER BY number",
            [start, end],
        )
        pauses = self._pauses([c["id"] for c in cases])
        cells: dict[tuple[str, str], list[Timer]] = defaultdict(list)
        late = []
        for case in cases:
            spans = [(p["started_at"], p["ended_at"]) for p in pauses[case["id"]]]
            for timer in timers(case, spans, levels, now):
                cells[case["severity"], timer.step].append(timer)
                if timer.state in ("late", "overdue"):
                    late.append({"case_id": case["id"], "number": case["number"],
                                 "title": case["title"], "severity": case["severity"],
                                 "assignee": case["assignee"], **timer.model_dump()})  # fmt: skip
        rows = []
        for severity in reversed(SEVERITIES):
            for step in COLUMN:
                found = cells.get((severity, step), [])
                done = sorted(t.minutes for t in found if t.at and t.minutes is not None)
                if not found:
                    continue
                rows.append({
                    "severity": severity, "step": step, "cases": len(found), "done": len(done),
                    "in_time": sum(t.state == "done" and t.target > 0 for t in found),
                    "late": sum(t.state in ("late", "overdue") for t in found),
                    "running": sum(t.state in ("running", "paused", "no_target") for t in found),
                    "missing": sum(t.state == "missing" for t in found),
                    "target": found[0].target, "median": _percentile(done, 0.5),
                    "p90": _percentile(done, 0.9),
                })  # fmt: skip
        return {"from": start, "to": end, "cases": len(cases), "rows": rows, "late": late}


def _percentile(values: list[int], share: float) -> int | None:
    if not values:
        return None
    return values[min(len(values) - 1, int(share * len(values)))]
