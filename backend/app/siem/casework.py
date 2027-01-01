"""The work of a team on its cases: tasks, who is on duty, and the handover between shifts."""

import json
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID
from zoneinfo import ZoneInfo

from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Store
from app.siem.alerts import AlertService
from app.siem.cases import CaseService, CaseUpdate
from app.siem.completeness import CompletenessPlan


class TaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=500)
    assignee: str = Field(default="", max_length=254)
    due_at: datetime | None = None


class TaskUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=2, max_length=500)
    assignee: str | None = Field(default=None, max_length=254)
    due_at: datetime | None = None
    status: Literal["open", "done", "dropped"] | None = None
    note: str | None = Field(default=None, max_length=2000)


class Roster(BaseModel):
    """People who take turns. Times are those of the place, so a shift begins at the same hour when
    the clocks change."""

    model_config = ConfigDict(extra="forbid")
    timezone: str = "UTC"
    people: list[str] = Field(min_length=1, max_length=50)
    first_day: date  # the first person begins here
    begins: str = Field(default="08:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    shift_hours: Literal[6, 8, 12, 24, 168] = 24
    weekdays: list[Annotated[int, Field(ge=0, le=6)]] = Field(  # 0 is Monday
        default_factory=lambda: list(range(7)), min_length=1, max_length=7
    )
    swaps: dict[date, str] = Field(
        default_factory=dict, max_length=400
    )  # a day that somebody else takes

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        return CompletenessPlan(timezone=value).timezone


def on_duty(roster: Roster, at: datetime) -> str:
    """Who it is at this moment. Empty: nobody, because this day of the week has no shift."""
    local = at.astimezone(ZoneInfo(roster.timezone)).replace(tzinfo=None)
    hour, minute = map(int, roster.begins.split(":"))
    begun = local - timedelta(hours=hour, minutes=minute)  # a night shift belongs to its first day
    days = (begun.date() - roster.first_day).days
    if days < 0 or begun.weekday() not in roster.weekdays:
        return ""
    if begun.date() in roster.swaps:
        return roster.swaps[begun.date()]
    if roster.shift_hours == 168:
        return roster.people[days // 7 % len(roster.people)]
    # Days without a shift do not count, so that nobody is skipped.
    worked = sum((roster.first_day + timedelta(days=i)).weekday() in roster.weekdays
                 for i in range(days % 7)) + days // 7 * len(roster.weekdays)  # fmt: skip
    per_day = 24 // roster.shift_hours
    return roster.people[(worked * per_day + begun.hour // roster.shift_hours) % len(roster.people)]


class CaseWork:
    def __init__(self, pg: Postgres, cases: CaseService, alerts: AlertService) -> None:
        self.pg, self.cases, self.alerts = pg, cases, alerts
        self.rosters = Store(pg, "roster", Roster, "roster")

    # --- tasks ---

    def tasks(self, case_id: UUID) -> list[dict[str, Any]]:
        self.cases.get(case_id)
        return [dict(r) for r in self.pg.all(
            "SELECT id, title, assignee, due_at, status, note, created_by, created_at, closed_by, "
            "closed_at FROM case_tasks WHERE case_id = %s ORDER BY status <> 'open', due_at NULLS LAST, "
            "created_at", [case_id])]  # fmt: skip

    def add_task(self, case_id: UUID, data: TaskInput, actor: str) -> dict[str, Any]:
        case = self.cases.get(case_id)
        if case.status == "closed":
            raise ConflictError("This case is closed. Open it again to add a task.")
        row = self.pg.one(
            "INSERT INTO case_tasks (case_id, title, assignee, due_at, created_by) VALUES "
            "(%s, %s, %s, %s, %s) RETURNING id, title, assignee, due_at, status",
            [case_id, data.title, data.assignee, data.due_at, actor])  # fmt: skip
        self.cases.record(case_id, "task", actor, f"Task: {data.title}")
        return dict(row or {})

    def update_task(
        self, case_id: UUID, task_id: UUID, change: TaskUpdate, actor: str
    ) -> dict[str, Any]:
        self.cases.get(case_id)
        values = change.model_dump(exclude_none=True)
        if not values:
            raise BadRequestError("Nothing was changed.")
        if change.status:
            closed = change.status != "open"
            values |= {
                "closed_by": actor if closed else "",
                "closed_at": datetime.now(UTC) if closed else None,
            }
        sets = ", ".join(f"{n} = %({n})s" for n in values)
        row = self.pg.one(
            f"UPDATE case_tasks SET {sets} WHERE id = %(id)s AND case_id = %(case)s "
            "RETURNING id, title, assignee, due_at, status, note",
            {**values, "id": task_id, "case": case_id})  # fmt: skip
        if row is None:
            raise NotFoundError("This task does not exist.")
        if change.status:
            self.cases.record(case_id, "task", actor, f"Task {change.status}: {row['title']}")
        return dict(row)

    # --- duty ---

    def duty(self, at: datetime | None = None) -> list[dict[str, Any]]:
        moment = at or datetime.now(UTC)
        return [{"roster": r.name, "person": on_duty(r.data, moment)} for r in self.rosters.all()]

    def preview(self, roster: Roster, days: int = 14) -> list[dict[str, Any]]:
        """Each change of the person in the next days."""
        zone = ZoneInfo(roster.timezone)
        at = datetime.now(zone).replace(minute=0, second=0, microsecond=0)
        found: list[dict[str, Any]] = []
        for hour in range(days * 24):
            moment = (at.astimezone(UTC) + timedelta(hours=hour)).astimezone(zone)
            person = on_duty(roster, moment)
            if not found or found[-1]["person"] != person:
                found.append({"from": moment, "person": person})
        return found

    # --- handover ---

    def hand_over(self, to: str, summary: str, actor: str) -> dict[str, Any]:
        """Keeps what was open at this moment, so nobody has to write it down."""
        if to == actor:
            raise BadRequestError("Hand over to somebody else.")
        cases = self.pg.all("SELECT id, number, title, severity, status FROM cases WHERE assignee = %s "
                            "AND status <> 'closed' ORDER BY number", [actor])  # fmt: skip
        tasks = self.pg.all("SELECT t.id, t.title, t.due_at, c.number FROM case_tasks t JOIN cases c ON "
                            "c.id = t.case_id WHERE t.assignee = %s AND t.status = 'open'", [actor])  # fmt: skip
        page = self.alerts.page(page_size=200, assignee=actor, status=["new", "investigating"])
        facts = {"cases": cases, "tasks": tasks,
                 "alerts": [{"id": a.id, "title": a.title, "severity": a.severity} for a in page.alerts]}  # fmt: skip
        row = self.pg.one(
            "INSERT INTO handovers (from_person, to_person, summary, facts) VALUES (%s, %s, %s, %s) "
            "RETURNING *", [actor, to, summary, Json(_plain(facts))])  # fmt: skip
        return {k: v for k, v in dict(row or {}).items() if k != "tenant"}

    def handovers(self, person: str) -> list[dict[str, Any]]:
        return [{k: v for k, v in r.items() if k != "tenant"} for r in self.pg.all(
            "SELECT * FROM handovers WHERE from_person = %(p)s OR to_person = %(p)s "
            "ORDER BY created_at DESC LIMIT 100", {"p": person})]  # fmt: skip

    def accept(self, handover_id: UUID, actor: str) -> dict[str, int]:
        """The work moves when the next person takes it, and not before. What changed hands in the
        meantime stays where it is."""
        with self.pg.tx() as c:
            row = c.execute(
                "SELECT * FROM handovers WHERE id = %s FOR UPDATE", [handover_id]
            ).fetchone()
            if row is None:
                raise NotFoundError("This handover does not exist.")
            if row["to_person"] != actor:
                raise ForbiddenError("This handover is for somebody else.")
            if row["accepted_at"]:
                raise ConflictError("You accepted it already.")
            c.execute("UPDATE handovers SET accepted_at = now() WHERE id = %s", [handover_id])
            tasks = c.execute(
                "UPDATE case_tasks SET assignee = %s WHERE assignee = %s AND status = 'open' "
                "AND id = ANY(%s::uuid[])",
                [actor, row["from_person"], [t["id"] for t in row["facts"]["tasks"]]]).rowcount  # fmt: skip
        moved = 0
        for item in row["facts"]["cases"]:
            case = self.cases.get(UUID(item["id"]))
            if case.assignee == row["from_person"] and case.status != "closed":
                self.cases.update(case.id, CaseUpdate(
                    assignee=actor, note=f"Handed over by {row['from_person']}"), actor)  # fmt: skip
                moved += 1
        return {"cases": moved, "tasks": tasks}


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))
