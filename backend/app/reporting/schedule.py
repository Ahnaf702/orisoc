"""When reports are made by themselves.

Periods follow the calendar of the organization and not the clock of the server: a day begins at
its own midnight, also when the clock changes. Every period is made once, however often the
service starts again, and periods that were missed are made up for.
"""

import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from itertools import pairwise
from typing import Any, Literal
from uuid import UUID
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.config import Severity
from app.core.errors import AppError, BadRequestError
from app.core.postgres import Postgres
from app.reporting.catalog import BusinessCalendar, Cadence, Language
from app.reporting.datasets import Period
from app.reporting.engine import Email, LinkInput, ReportEngine, RunInput
from app.reporting.formats import Form
from app.reporting.metrics import WORK, measure
from app.services.store import Record, Store
from app.services.users import Permission, User
from app.siem.schema import SEVERITIES

logger = logging.getLogger("reporting")
MAKE_UP = 7  # periods that were missed
TRIES = 3


class Threshold(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metric: str
    is_above: bool = True
    value: float
    hours: int = Field(default=24, ge=1, le=720)

    @model_validator(mode="after")
    def _known(self) -> "Threshold":
        if self.metric not in WORK:
            raise ValueError(f"There is no metric named {self.metric}.")
        return self


class ReportSchedule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template: str = Field(max_length=80)
    cadence: Cadence
    hour: int = Field(default=6, ge=0, le=23)
    minute: int = Field(default=0, ge=0, le=59)
    wait_minutes: int = Field(default=15, ge=0, le=1440)  # for events that come late
    language: Language = "en"
    forms: list[Form] = Field(default=["pdf"], min_length=1, max_length=7)
    recipients: list[Email] = Field(default_factory=list, max_length=100)
    needs_approval: bool = True  # recipients hear of it when it is final
    threshold: Threshold | None = None
    min_severity: Severity = "high"  # for reports about incidents
    update_hours: int = Field(
        default=0, ge=0, le=168
    )  # while an incident is open. 0: only at its begin and end
    narrative: Literal["none", "fixed"] = "fixed"  # a model is asked only by a person
    owner: str = ""  # the report is made with the rights of this person, looked at each time
    since: datetime | None = None  # periods that ended before are not made
    is_enabled: bool = True

    @model_validator(mode="after")
    def _whole(self) -> "ReportSchedule":
        if self.cadence in ("live", "audit", "ad_hoc"):
            raise ValueError("Reports of this kind are made when somebody asks for them.")
        if (self.cadence == "threshold") != (self.threshold is not None):
            raise ValueError(
                "A threshold belongs to the schedule of the kind threshold, and only there."
            )
        return self


class ScheduleInput(ReportSchedule):
    name: str = Field(min_length=2, max_length=120)
    version: int | None = None


@dataclass(frozen=True)
class Slot:
    key: str
    start: datetime
    end: datetime
    due: datetime
    case_id: UUID | None = None


def _at(day: date, hour: int, zone: ZoneInfo, minute: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=zone).astimezone(UTC)


def _month(day: date, change: int) -> date:
    number = day.year * 12 + day.month - 1 + change
    return date(number // 12, number % 12 + 1, 1)


def _bounds(
    cadence: str, calendar: BusinessCalendar, now: datetime
) -> Iterator[tuple[str, datetime, datetime]]:
    """Periods that are over, the latest first."""
    zone = ZoneInfo(calendar.timezone)
    today = now.astimezone(zone).date()
    if cadence == "shift":
        begins = sorted(
            (_at(today + timedelta(days=d), h, zone), today + timedelta(days=d), h)
            for d in range(-10, 2)
            for h in calendar.shifts
        )
        for (start, day, hour), (end, _, _) in reversed(list(pairwise(begins))):
            if end <= now:
                yield f"{day.isoformat()}T{hour:02}", start, end
        return
    for back in range(40):
        if cadence == "daily":
            first, last = today - timedelta(days=back + 1), today - timedelta(days=back)
        elif cadence == "weekly":
            begin = today - timedelta(days=(today.weekday() - calendar.week_starts) % 7)
            first, last = begin - timedelta(days=7 * (back + 1)), begin - timedelta(days=7 * back)
        elif cadence == "monthly":
            first, last = _month(today, -back - 1), _month(today, -back)
        elif cadence == "quarterly":
            quarter = date(today.year, 3 * ((today.month - 1) // 3) + 1, 1)
            first, last = _month(quarter, -3 * (back + 1)), _month(quarter, -3 * back)
        else:
            first, last = date(today.year - back - 1, 1, 1), date(today.year - back, 1, 1)
        yield first.isoformat(), _at(first, 0, zone), _at(last, 0, zone)


def slots(schedule: ReportSchedule, calendar: BusinessCalendar, now: datetime) -> list[Slot]:
    """The periods that are due, the oldest first."""
    zone, found = ZoneInfo(calendar.timezone), list[Slot]()
    for key, start, end in _bounds(schedule.cadence, calendar, now):
        if (schedule.since and end <= schedule.since) or len(found) >= MAKE_UP:
            break
        due = end + timedelta(minutes=schedule.wait_minutes)
        if schedule.cadence != "shift":
            day = end.astimezone(zone).date()
            for _ in range(31):
                if day.weekday() in calendar.days and day not in calendar.holidays:
                    break
                day += timedelta(days=1)
            due = max(due, _at(day, schedule.hour, zone, schedule.minute))
        if due <= now:
            found.append(Slot(f"{schedule.cadence}:{key}", start, end, due))
    return found[::-1]


Rights = Callable[[str], tuple[User | None, frozenset[Permission]]]


class ScheduleService:
    """`rights` says who somebody is and what they may do now. `seen_by` gives the engine and the
    services as this person may use them."""

    def __init__(
        self,
        pg: Postgres,
        rights: Rights,
        seen_by: Callable[[User], tuple[ReportEngine, Any]],
        delivery: Any,
        provider: Any = None,
    ) -> None:
        self.pg, self.rights, self.seen_by, self.delivery, self.provider = (
            pg,
            rights,
            seen_by,
            delivery,
            provider,
        )
        self.store = Store(pg, "report_schedule", ReportSchedule, "schedule")
        self.engine = ReportEngine(pg)

    def save(
        self,
        data: ScheduleInput,
        actor: str,
        permissions: frozenset[Permission],
        record_id: UUID | None = None,
    ) -> Record[ReportSchedule]:
        template = self.engine.designs.find(data.template)
        if template.needs_case != (data.cadence == "incident"):
            raise BadRequestError(
                "A report about one case needs the kind incident."
                if template.needs_case
                else "Only a report about one case can have the kind incident."
            )
        if lacking := sorted(set(template.needs) - permissions):
            raise BadRequestError(
                f"The report is made with your rights, and you lack {', '.join(lacking)}."
            )
        policy = self.engine.policy()
        for recipient in data.recipients:
            user, _ = self.rights(recipient)
            if user is None or not user.is_active or not policy.allows(recipient):
                raise BadRequestError(
                    f"{recipient} cannot get reports: it needs an active account and a place on the list of recipients."
                )
        kept = ReportSchedule(
            **{
                **data.model_dump(exclude={"name", "version"}),
                "owner": actor,
                "since": datetime.now(UTC),
            }
        )
        if record_id:
            before = self.store.get(record_id)
            kept = kept.model_copy(update={"since": before.data.since})
            return self.store.update(
                record_id, data.name, kept, actor, data.version or before.version
            )
        return self.store.create(data.name, kept, actor)

    def _slots(
        self,
        record: Record[ReportSchedule],
        now: datetime,
        services: Any,
        permissions: frozenset[Permission],
    ) -> list[Slot]:
        data = record.data
        if data.cadence == "incident":
            return list(self._incidents(data, now))
        if data.threshold:
            limit = data.threshold
            start = now - timedelta(hours=limit.hours)
            value = measure(limit.metric, services, Period(start, now, now), permissions).value
            # Something unknown is not over a limit, and it is not below one either.
            if value is None or (value <= limit.value if limit.is_above else value >= limit.value):
                return []
            return [Slot(f"threshold:{now.date().isoformat()}", start, now, now)]
        return slots(data, self.engine.designs.calendar(), now)

    def _incidents(self, data: ReportSchedule, now: datetime) -> Iterator[Slot]:
        wanted = [
            s for s in SEVERITIES if SEVERITIES.index(s) >= SEVERITIES.index(data.min_severity)
        ]
        for case in self.pg.all("SELECT id, created_at, closed_at FROM cases WHERE severity = ANY(%s) AND created_at >= %s AND (closed_at IS NULL OR closed_at > %s) ORDER BY number",
                                [wanted, data.since or now, now - timedelta(days=7)]):  # fmt: skip
            begin, end = case["created_at"], case["closed_at"]
            yield Slot(
                f"case:{case['id']}:opened", begin - timedelta(days=1), now, begin, case["id"]
            )
            if data.update_hours and end is None:
                number = int((now - begin) / timedelta(hours=data.update_hours))
                if number:
                    yield Slot(
                        f"case:{case['id']}:{number * data.update_hours}h",
                        begin - timedelta(days=1),
                        now,
                        now,
                        case["id"],
                    )
            if end is not None:
                yield Slot(
                    f"case:{case['id']}:closed:{end:%Y%m%d%H%M}",
                    begin - timedelta(days=1),
                    end + timedelta(seconds=1),
                    end,
                    case["id"],
                )

    def run_due(self, now: datetime | None = None) -> list[dict[str, Any]]:
        now, made = now or datetime.now(UTC), []
        self.engine.recover()
        for record in self.store.all():
            if record.data.is_enabled:
                try:
                    made += self._run(record, now)
                except AppError as exc:
                    logger.warning(
                        "schedule_failed",
                        extra={"schedule": record.name, "error": exc.message[:300]},
                    )
        return made

    def _run(self, record: Record[ReportSchedule], now: datetime) -> list[dict[str, Any]]:
        data, made = record.data, []
        owner, permissions = self.rights(data.owner)
        if owner is None or not owner.is_active or "reports:write" not in permissions:
            self._tell_once(f"schedule:{record.id}:{now.date()}", f"The report {record.name} is not made",
                            f"{data.owner} has no active account with the right reports:write any more. Somebody else has to take over the schedule.")  # fmt: skip
            return []
        engine, services = self.seen_by(owner)
        for slot in self._slots(record, now, services, permissions):
            known = self.pg.one(
                "SELECT id, status, attempts FROM report_runs WHERE schedule_id = %s AND period_key = %s AND corrects IS NULL",
                [record.id, slot.key],
            )
            if known and not (
                known["status"] == "queued"
                or (known["status"] == "failed" and known["attempts"] < TRIES)
            ):
                continue
            if known:
                self.pg.run(
                    "UPDATE report_runs SET status = 'queued' WHERE id = %s AND status = 'failed'",
                    [known["id"]],
                )
                run_id = known["id"]
            else:
                wanted = RunInput(
                    template=data.template,
                    start=slot.start,
                    end=slot.end,
                    case_id=slot.case_id,
                    language=data.language,
                    narrative=data.narrative,
                )
                row = engine.start(
                    wanted, data.owner, schedule_id=record.id, key=slot.key, limit=False
                )
                if row is None:
                    continue  # another process makes it
                run_id = row["id"]
            done = engine.work(run_id, services, permissions, self.provider, now)
            made.append(done)
            if done["status"] == "draft" and not data.needs_approval:
                self.deliver(done)
            elif done["status"] == "draft":
                self._tell_once(
                    f"review:{run_id}",
                    f"{done['title']} waits for its review",
                    "A report was made by its schedule. Somebody else has to review and approve it before it is delivered.",
                )
            elif done["status"] == "failed" and done["attempts"] >= TRIES:
                self._tell_once(
                    f"failed:{run_id}", f"{done['title']} could not be made", done["problem"]
                )
        return made

    def _tell_once(self, dedupe: str, subject: str, text: str) -> None:
        self.delivery.queue("report", dedupe, subject, text, link="/reports", severity="medium")

    def deliver(self, run: dict[str, Any]) -> list[dict[str, str]]:
        """Links for the recipients of its schedule. Each one is looked at again now."""
        if run["schedule_id"] is None:
            return []
        try:
            data = self.store.get(run["schedule_id"]).data
        except AppError:
            return []  # the schedule was deleted
        _, maker = self.rights(data.owner)
        results = []
        for recipient in data.recipients:
            user, permissions = self.rights(recipient)
            for form in data.forms:
                try:
                    if user is not None:
                        # The groups that the recipient is not in count too, not only the rights.
                        reader, _ = self.seen_by(user)
                        if why := reader.refusal(run, permissions):
                            raise BadRequestError(why)
                    self.engine.share(
                        run["id"],
                        LinkInput(
                            recipient=recipient, form=form, hours=self.engine.policy().max_hours
                        ),
                        data.owner,
                        maker,
                        user,
                        permissions,
                    )
                    results.append({"recipient": recipient, "form": form, "result": "sent"})
                except AppError as exc:
                    self.engine.note(run["id"], recipient, "denied", form, why=exc.message)
                    results.append({"recipient": recipient, "form": form, "result": exc.message})
        self.delivery.queue(
            "report",
            f"run:{run['id']}",
            f"Report: {run['title']}",
            f"{run['title']} is ready. Sign in to read it.",
            link="/reports",
        )
        return results
