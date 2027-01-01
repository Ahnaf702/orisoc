"""Playbooks: what the team agreed to do about a kind of alert, step by step.

A playbook is written as a draft, and a second person puts it into use. Each run keeps the version
that it began with. Steps can branch, wait, ask a person, ask an outside system, and request
response actions. The rules for actions stay: simulation is the default, and a live action waits for
the approval of a person, whoever or whatever asked for it.

A run survives a restart, because its place is in the database, and a step that was done is not
done again. One switch stops all runs of a tenant.
"""

import hashlib
import hmac
import json
import logging
import re
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.config import Severity
from app.core.errors import AppError, BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.semantic import TimeRange
from app.services.store import Record, Store
from app.siem.alerts import Alert
from app.siem.cases import CaseInput, CaseService
from app.siem.logs import LogQuery
from app.siem.query import quote
from app.siem.response import KINDS, Action, ActionInput, ResponseService
from app.siem.schema import SEVERITIES

logger = logging.getLogger("playbooks")
STEP = r"^[a-z][a-z0-9_]{0,39}$"
MAX_STEPS = 60
MAX_DONE = 300  # steps of one run, so that a loop ends
Name = Annotated[str, Field(pattern=STEP)]
Next = Annotated[str, Field(pattern=r"^([a-z][a-z0-9_]{0,39})?$")]  # empty: the run ends


def known_zone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"there is no time zone named {value}") from exc
    return value


class _Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=200)
    next: Next = ""

    def targets(self) -> list[str]:
        return [self.next]


class ActionStep(_Step):
    type: Literal["action"]
    action: str = Field(max_length=40)
    target: str = Field(min_length=1, max_length=300)  # {user}, {host}, {src_ip} or a fixed value
    adapter: Literal["simulation", "platform", "webhook"] = "simulation"
    parameters: dict[str, str] = Field(default_factory=dict, max_length=5)
    on_failure: Next = ""  # also when a person rejects it, or nobody decides
    undo_on_stop: bool = False

    def targets(self) -> list[str]:
        return [self.next, self.on_failure]


class QuestionStep(_Step):
    """A person decides. Nothing goes on without an answer, or the way for no answer."""

    type: Literal["question"]
    text: str = Field(min_length=3, max_length=2000)
    answers: dict[Annotated[str, Field(min_length=1, max_length=60)], Next] = Field(
        min_length=1, max_length=8
    )
    needs_approver: bool = False
    timeout_minutes: int = Field(default=0, ge=0, le=20_160)  # 0: waits as long as it takes
    on_timeout: Next = ""

    def targets(self) -> list[str]:
        return [*self.answers.values(), self.on_timeout]


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    field: str = Field(pattern=r"^[a-z][a-z0-9_.]{0,60}$")
    op: Literal["is", "is_not", "in", "at_least", "contains", "exists"] = "is"
    value: str = Field(default="", max_length=2000)
    next: Next = ""


class BranchStep(_Step):
    """The first condition that is true decides. `next` is the way when none is."""

    type: Literal["branch"]
    cases: list[Condition] = Field(min_length=1, max_length=20)

    def targets(self) -> list[str]:
        return [*(c.next for c in self.cases), self.next]


class WaitStep(_Step):
    type: Literal["wait"]
    minutes: int = Field(ge=1, le=20_160)


class NoteStep(_Step):
    """Writes into the case, and adds a task when there is somebody or something to do."""

    type: Literal["note"]
    text: str = Field(min_length=1, max_length=2000)
    as_task: bool = False


class CallbackStep(_Step):
    """Waits until an outside system reports back, at an address that is valid for this step only."""

    type: Literal["callback"]
    timeout_minutes: int = Field(default=60, ge=1, le=20_160)
    on_failure: Next = ""

    def targets(self) -> list[str]:
        return [self.next, self.on_failure]


class ParallelStep(_Step):
    """Several ways at the same time. Each is a run of its own that begins at the named step and is
    over when its last step has no next one."""

    type: Literal["parallel"]
    branches: dict[Name, Name] = Field(min_length=2, max_length=8)
    join: Literal["all", "any"] = "all"  # "any": the first that is done ends the others
    timeout_minutes: int = Field(default=0, ge=0, le=20_160)
    on_failure: Next = ""  # one failed, or the time is over

    def targets(self) -> list[str]:
        return [self.next, self.on_failure]

    def inside(self) -> list[str]:
        return list(self.branches.values())


class LoopStep(_Step):
    """Does the steps from `body` again, at most `times` times, until the condition holds."""

    type: Literal["loop"]
    body: Name
    times: int = Field(ge=1, le=20)
    until: Condition | None = None
    pause_minutes: int = Field(default=0, ge=0, le=1440)
    on_failure: Next = ""

    def targets(self) -> list[str]:
        return [self.next, self.on_failure]

    def inside(self) -> list[str]:
        return [self.body]


class SubflowStep(_Step):
    """Runs another playbook that is in use, and waits for it."""

    type: Literal["subflow"]
    playbook: str = Field(min_length=2, max_length=120)
    on_failure: Next = ""

    def targets(self) -> list[str]:
        return [self.next, self.on_failure]


class WindowStep(_Step):
    """Waits until the maintenance window is open. Inside of it, the run goes on at once."""

    type: Literal["window"]
    timezone: str = "UTC"
    days: list[int] = Field(
        default=[0, 1, 2, 3, 4, 5, 6], min_length=1, max_length=7
    )  # Monday is 0
    opens: int = Field(ge=0, le=23)
    closes: int = Field(ge=1, le=24)  # before the hour of opening: on the next day
    unless: Condition | None = None  # an emergency does not wait

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        return known_zone(value)


class CheckStep(_Step):
    """Looks in the logs whether something is there, such as new events after a containment. It
    only reads. Values of the run are put into the search as quoted text."""

    type: Literal["check"]
    query: str = Field(min_length=1, max_length=2000)
    minutes: int = Field(
        default=60, ge=1, le=43_200
    )  # how far back, and never before the run began when `after` is set
    after: bool = True
    at_least: int = Field(default=1, ge=1, le=1_000_000)
    found: Next = ""

    def targets(self) -> list[str]:
        return [self.found, self.next]


Step = Annotated[
    ActionStep | QuestionStep | BranchStep | WaitStep | NoteStep | CallbackStep | ParallelStep | LoopStep
    | SubflowStep | WindowStep | CheckStep,
    Field(discriminator="type"),
]  # fmt: skip


class Timetable(BaseModel):
    model_config = ConfigDict(extra="forbid")
    every: Literal["hour", "day", "week"] = "day"
    hour: int = Field(default=6, ge=0, le=23)
    day: int = Field(default=0, ge=0, le=6)  # Monday is 0
    timezone: str = "UTC"

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        return known_zone(value)

    def last(self, now: datetime) -> datetime:
        """The latest moment at which it was time."""
        local = now.astimezone(ZoneInfo(self.timezone)).replace(minute=0, second=0, microsecond=0)
        if self.every != "hour":
            local = local.replace(hour=self.hour)
            while local > now or (self.every == "week" and local.weekday() != self.day):
                local = (local.replace(tzinfo=None) - timedelta(days=1)).replace(
                    tzinfo=ZoneInfo(self.timezone)
                )
        return local.astimezone(UTC)


class Trigger(BaseModel):
    """What starts it, apart from a person. Without anything here, only people do."""

    model_config = ConfigDict(extra="forbid")
    rules: list[str] = Field(default_factory=list, max_length=100)
    min_severity: Severity | Literal[""] = ""
    open_case: bool = False  # for an alert that is in no case
    exclude: list[Condition] = Field(
        default_factory=list, max_length=20
    )  # one that holds keeps it from starting
    once_per: str = Field(
        default="", pattern=r"^([a-z][a-z0-9_.]{0,60})?$"
    )  # a field, such as user
    once_minutes: int = Field(
        default=0, ge=0, le=43_200
    )  # the same value does not start it again in this time
    cases_from: Severity | Literal[""] = ""  # new cases with at least this severity
    timetable: Timetable | None = None
    webhook: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,40}$")]] = Field(
        default_factory=list, max_length=20)  # fmt: skip
    # The values that an outside system may send. Empty: it may not start the playbook.

    def fits(self, alert: Alert, code: str) -> bool:
        if not self.rules and not self.min_severity:
            return False
        if self.rules and not {alert.rule_name, code} & set(self.rules):
            return False
        return not self.min_severity or (
            SEVERITIES.index(alert.severity) >= SEVERITIES.index(self.min_severity))  # fmt: skip


class Playbook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(default="", max_length=2000)
    trigger: Trigger = Trigger()
    start: Name
    steps: dict[Name, Step] = Field(min_length=1, max_length=MAX_STEPS)
    owner: str = Field(default="", max_length=254)
    evidence: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.]{0,60}$")]] = Field(
        default_factory=list, max_length=20)  # fmt: skip
    # Values without which it does not start, such as the user.
    approval: str = Field(default="", max_length=1000)  # who decides about what, in words
    connectors: list[str] = Field(default_factory=list, max_length=20)  # what a live run needs
    manual_recovery: str = Field(
        default="", max_length=3000
    )  # what people do when a step cannot be undone
    max_hours: int = Field(
        default=0, ge=0, le=24 * 90
    )  # a run that takes longer fails. 0: no limit

    @model_validator(mode="after")
    def _whole(self) -> "Playbook":
        if self.start not in self.steps:
            raise ValueError("the first step does not exist")
        for name, step in self.steps.items():
            for target in step.targets():
                if target and target not in self.steps:
                    raise ValueError(f"{name} goes on to {target}, which does not exist")
            if isinstance(step, ActionStep) and step.action not in KINDS:
                raise ValueError(f"{name}: there is no action named {step.action}")
        for name, step in self.steps.items():
            for target in step.inside() if isinstance(step, ParallelStep | LoopStep) else []:
                if target not in self.steps:
                    raise ValueError(f"{name} begins {target}, which does not exist")
                if self._leads_to(target, name):
                    raise ValueError(
                        f"{name} begins itself again. Use a loop with a number of times"
                    )
        reached, left = {self.start}, [self.start]
        while left:
            at_ = self.steps[left.pop()]
            for target in [
                *at_.targets(),
                *(at_.inside() if isinstance(at_, ParallelStep | LoopStep) else []),
            ]:
                if target and target not in reached:
                    reached.add(target)
                    left.append(target)
        if lost := set(self.steps) - reached:
            raise ValueError(f"nothing leads to {sorted(lost)[0]}")
        # A way back is fine when something in it waits. Otherwise it would run without end.
        quick = {n: [t for t in s.targets() if t] for n, s in self.steps.items()
                 if isinstance(s, BranchStep | NoteStep | CheckStep | WindowStep)}  # fmt: skip
        for name in quick:
            seen, left = set(), list(quick[name])
            while left:
                at = left.pop()
                if at == name:
                    raise ValueError(f"{name} comes back to itself without a pause")
                if at in quick and at not in seen:
                    seen.add(at)
                    left += quick[at]
        return self

    def _leads_to(self, start: str, wanted: str) -> bool:
        seen, left = set[str](), [start]
        while left:
            at = left.pop()
            if at == wanted:
                return True
            if at in self.steps and at not in seen:
                seen.add(at)
                step = self.steps[at]
                left += [
                    t
                    for t in [
                        *step.targets(),
                        *(step.inside() if isinstance(step, ParallelStep | LoopStep) else []),
                    ]
                    if t
                ]
        return False


class _Switch(BaseModel):
    """Its state is all that matters."""


class Run(BaseModel):
    id: UUID
    playbook_id: UUID
    name: str
    version: int
    status: Literal["running", "waiting", "done", "failed", "stopped", "compensated"]
    step: str
    context: dict[str, Any]
    wake_at: datetime | None
    case_id: UUID | None
    alert_id: UUID | None
    started_by: str
    started_at: datetime
    finished_at: datetime | None
    result: str
    parent_id: UUID | None = None


MAX_DEPTH = 4  # playbooks inside of playbooks
_RUN = ("id, playbook_id, name, version, status, step, context, wake_at, case_id, alert_id, started_by, "
        "started_at, finished_at, result, parent_id")  # fmt: skip


class PlaybookService:
    def __init__(
        self, pg: Postgres, response: ResponseService, cases: CaseService, secret: str,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self.pg, self.response, self.cases, self._secret, self._clock = (
            pg,
            response,
            cases,
            secret,
            clock,
        )
        self.store = Store(pg, "playbook", Playbook, "playbook")

    # --- definitions ---

    def save(self, name: str, data: Playbook, actor: str, record_id: UUID | None = None,
             version: int = 0) -> Record[Playbook]:  # fmt: skip
        """A change makes it a draft again, until somebody else puts it into use."""
        if record_id is None:
            return self.store.create(name, data, actor, status="draft")
        return self.store.update(record_id, name, data, actor, version, status="draft")

    def publish(self, record_id: UUID, version: int, actor: str) -> Record[Playbook]:
        found = self.store.get(record_id)
        if found.status == "active":
            raise ConflictError("It is in use already.")
        # Whoever wrote any part of it since it was last in use.
        writers = set()
        for change in self.store.history(record_id):
            if change.change == "published":
                break
            if change.change in ("created", "updated", "restored"):
                writers.add(change.actor)
        if actor in writers:
            raise ForbiddenError("Somebody who did not write it has to put it into use.")
        return self.store.update(record_id, found.name, found.data, actor, version, status="active",
                                 change="published")  # fmt: skip

    @property
    def is_paused(self) -> bool:
        row = self.pg.one("SELECT status FROM config_records WHERE kind = 'playbook_switch' "
                          "AND name = 'all' AND status <> 'deleted'")  # fmt: skip
        return bool(row and row["status"] == "paused")

    def switch(self, actor: str, *, paused: bool) -> None:
        """Stops the start of runs and every next step. Actions that wait for approval stay there."""
        switches = Store(self.pg, "playbook_switch", _Switch, "switch")
        found, status = switches.named("all"), "paused" if paused else "active"
        if found:
            switches.update(found.id, "all", _Switch(), actor, status=status, change="status")
        else:
            switches.create("all", _Switch(), actor, status=status)

    # --- runs ---

    def start(
        self, playbook: Record[Playbook], actor: str, *, dedupe: str = "", alert: Alert | None = None,
        case_id: UUID | None = None, values: dict[str, str] | None = None,
    ) -> Run | None:  # fmt: skip
        """Nothing for a trigger that started it before."""
        if playbook.status != "active":
            raise ConflictError(
                "This playbook is not in use. Somebody else has to approve it first."
            )
        if self.is_paused:
            raise ConflictError("All playbooks are paused.")
        context: dict[str, Any] = {**(values or {})}
        if alert:
            context |= {
                "severity": alert.severity, "rule": alert.rule_name, "title": alert.title,
                "user": alert.user, "host": alert.host, "src_ip": alert.src_ip,
                "risk_score": str(alert.risk_score), "events": str(alert.event_count),
                "techniques": ",".join(alert.mitre),
            }  # fmt: skip
        if missing := [
            name for name in playbook.data.evidence if not str(context.get(name) or "").strip()
        ]:
            raise BadRequestError(
                f"This playbook needs a value for {', '.join(missing)} before it starts."
            )
        row = self.pg.one(
            "INSERT INTO playbook_runs (playbook_id, name, version, definition, dedupe, context, step, "
            "case_id, alert_id, started_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            f"ON CONFLICT (tenant, dedupe) DO NOTHING RETURNING {_RUN}",
            [playbook.id, playbook.name, playbook.version, Jsonb(playbook.data.model_dump(mode="json")),
             dedupe or f"person:{uuid4()}", Jsonb(context), playbook.data.start, case_id,
             alert.id if alert else None, actor],
        )  # fmt: skip
        return self.advance(row["id"]) if row else None

    def on_alerts(self, created: Iterable[Alert], codes: dict[UUID, str]) -> int:
        count = 0
        alerts = list(created)
        playbooks = self.store.all("active") if alerts and not self.is_paused else []
        for playbook in playbooks:
            for alert in alerts:
                if not playbook.data.trigger.fits(
                    alert, codes.get(alert.rule_id, "")
                ) or self._is_excluded(playbook, alert):
                    continue
                try:
                    count += self.start(
                        playbook, f"playbook:{playbook.name}", alert=alert,
                        case_id=self._case_of(alert, playbook),
                        dedupe=f"{playbook.id}:{alert.id}") is not None  # fmt: skip
                except BadRequestError as exc:
                    # Not enough is known. The others still start.
                    logger.info(
                        "playbook_not_started",
                        extra={"playbook": playbook.name, "why": exc.message},
                    )
        return count

    def _is_excluded(self, playbook: Record[Playbook], alert: Alert) -> bool:
        trigger = playbook.data.trigger
        values = {"severity": alert.severity, "rule": alert.rule_name, "title": alert.title, "user": alert.user, "host": alert.host,
                  "src_ip": alert.src_ip, "risk_score": str(alert.risk_score), "events": str(alert.event_count), "techniques": ",".join(alert.mitre)}  # fmt: skip
        if any(_holds(c, values) for c in trigger.exclude):
            return True
        value = values.get(trigger.once_per, "")
        if not trigger.once_minutes or not value:
            return False
        return self.pg.one("SELECT 1 AS n FROM playbook_runs WHERE playbook_id = %s AND context->>%s = %s AND started_at > %s LIMIT 1",
                           [playbook.id, trigger.once_per, value, self._clock() - timedelta(minutes=trigger.once_minutes)]) is not None  # fmt: skip

    def on_time(self) -> int:
        """New cases and timetables. Each case and each time starts a playbook once."""
        if self.is_paused:
            return 0
        count, now = 0, self._clock()
        for playbook in self.store.all("active"):
            trigger, name = playbook.data.trigger, f"playbook:{playbook.name}"
            try:
                if trigger.cases_from:
                    wanted = [
                        s
                        for s in SEVERITIES
                        if SEVERITIES.index(s) >= SEVERITIES.index(trigger.cases_from)
                    ]
                    since = max(now - timedelta(hours=6), playbook.updated_at)
                    for case in self.pg.all(
                        "SELECT id, title, severity, risk_score FROM cases WHERE severity = ANY(%s) AND created_at >= %s AND status <> 'closed'",
                        [wanted, since],
                    ):
                        values = {
                            "title": case["title"],
                            "severity": case["severity"],
                            "risk_score": str(case["risk_score"]),
                        }
                        if not any(_holds(c, values) for c in trigger.exclude):
                            count += (
                                self.start(
                                    playbook,
                                    name,
                                    case_id=case["id"],
                                    values=values,
                                    dedupe=f"{playbook.id}:case:{case['id']}",
                                )
                                is not None
                            )
                if trigger.timetable:
                    due = trigger.timetable.last(now)
                    if due >= playbook.updated_at and now - due < timedelta(hours=6):
                        count += (
                            self.start(
                                playbook,
                                name,
                                values={"time": due.isoformat()},
                                dedupe=f"{playbook.id}:time:{due:%Y%m%d%H}",
                            )
                            is not None
                        )
            except AppError as exc:
                logger.warning(
                    "playbook_not_started", extra={"playbook": playbook.name, "why": exc.message}
                )
        return count

    def hook_key(self, playbook_id: UUID) -> str:
        """The secret with which an outside system signs. It ends when the secret of the server changes."""
        text = f"playbook-hook\0{self.pg.tenant}\0{playbook_id}".encode()
        return hmac.new(self._secret.encode(), text, hashlib.sha256).hexdigest()

    def on_hook(
        self, playbook_id: UUID, body: bytes, sent_at: str, signature: str
    ) -> dict[str, Any]:
        """Starts a playbook for an outside system. The signature is over the time and the content, and
        the same message starts nothing twice."""
        try:
            at = datetime.fromtimestamp(int(sent_at), UTC)
        except (ValueError, OverflowError, OSError):
            at = datetime(1970, 1, 1, tzinfo=UTC)
        wanted = hmac.new(
            self.hook_key(playbook_id).encode(), sent_at.encode() + b"." + body, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(wanted.encode(), signature.encode()) or abs(
            self._clock() - at
        ) > timedelta(minutes=5):
            raise NotFoundError("This address does not exist.")
        playbook = self.store.get(playbook_id)
        allowed = playbook.data.trigger.webhook
        if not allowed:
            raise NotFoundError("This address does not exist.")
        try:
            given = json.loads(body)
        except ValueError as exc:
            raise BadRequestError("The content has to be JSON.") from exc
        if not isinstance(given, dict) or set(given) - set(allowed):
            raise BadRequestError(f"Only these values are taken: {', '.join(allowed)}.")
        values = {k: "".join(c for c in str(v) if c.isprintable())[:500] for k, v in given.items()}
        run = self.start(
            playbook,
            f"webhook:{playbook.name}"[:200],
            values=values,
            dedupe=f"{playbook_id}:hook:{signature}",
        )
        return {"started": run is not None}

    def _case_of(self, alert: Alert, playbook: Record[Playbook]) -> UUID | None:
        row = self.pg.one("SELECT case_id FROM case_alerts WHERE alert_id = %s LIMIT 1", [alert.id])
        if row or not playbook.data.trigger.open_case:
            return row["case_id"] if row else None
        started = self.pg.one("SELECT 1 AS x FROM playbook_runs WHERE dedupe = %s",
                              [f"{playbook.id}:{alert.id}"])  # fmt: skip
        if started:
            return None
        made = self.cases.create(CaseInput(title=alert.title[:200], alert_ids=[alert.id]),
                                 f"playbook:{playbook.name}")  # fmt: skip
        return made.id

    def advance(self, run_id: UUID) -> Run:
        """Goes on with a run, with those inside of it, and with the one around it when it is over."""
        run = self._advance(run_id)
        for _ in range(MAX_DONE):
            if run.status != "waiting":
                break
            inside = self.pg.all(
                "SELECT k.id FROM playbook_branches b JOIN playbook_runs k ON k.id = b.child_id WHERE b.run_id = %s AND k.status = 'running'",
                [run_id],
            )
            if not inside:
                break
            for row in inside:
                self.advance(row["id"])
            run = self._advance(run_id)
        if run.finished_at and run.parent_id:
            self._advance(run.parent_id)
        return run

    def _advance(self, run_id: UUID) -> Run:
        """Goes on until the run has to wait. The lock on the row makes sure that two processes do
        not do the same step."""
        for _ in range(MAX_DONE):
            with self.pg.tx() as c:
                row = c.execute(f"SELECT {_RUN}, definition FROM playbook_runs WHERE id = %s FOR UPDATE",
                                [run_id]).fetchone()  # fmt: skip
                if row is None:
                    raise NotFoundError("This run does not exist.")
                definition = row.pop("definition")
                run = Run(**row)
                if run.status not in ("running", "waiting") or self.is_paused:
                    return run
                count = c.execute("SELECT count(*) AS n FROM playbook_steps WHERE run_id = %s",
                                  [run_id]).fetchone()  # fmt: skip
                if count and count["n"] >= MAX_DONE:
                    self._finish(c, run, "failed", "The run did too many steps and was ended.")
                    continue
                playbook = Playbook(**definition)
                if playbook.max_hours and self._clock() - run.started_at > timedelta(
                    hours=playbook.max_hours
                ):
                    self._log(
                        c, run, run.step, "no_answer", "platform", {"hours": playbook.max_hours}
                    )
                    self._end_inside(c, run.id, "The playbook took too long.")
                    self._finish(
                        c, run, "failed", f"It took longer than {playbook.max_hours} hours."
                    )
                    continue
                step = playbook.steps[run.step]
                try:
                    moved, following = self._do(c, run, run.step, step)
                except AppError as exc:
                    self._log(c, run, run.step, "failed", "platform", {"problem": exc.message})
                    moved, following = True, str(getattr(step, "on_failure", ""))
                    if not following:
                        self._finish(c, run, "failed", f"{step.title}: {exc.message}")
                        continue
                if not moved:
                    return self._read(c, run_id)
                if following:
                    c.execute("UPDATE playbook_runs SET step = %s, status = 'running', wake_at = NULL "
                              "WHERE id = %s", [following, run_id])  # fmt: skip
                else:
                    self._finish(c, run, "done", "All steps are done.")
        return self.get(run_id)

    def _do(self, c: Any, run: Run, name: str, step: Any) -> tuple[bool, str]:
        """Whether the step is over, and which one follows."""
        if isinstance(step, BranchStep):
            hit = next((i for i, case in enumerate(step.cases) if _holds(case, run.context)), None)
            following = step.next if hit is None else step.cases[hit].next
            self._log(c, run, name, "decided", "platform", {"case": hit, "next": following})
            return True, following
        if isinstance(step, NoteStep):
            text = _fill(step.text, run.context)
            if run.case_id:
                self._in_case(c, run, text, as_task=step.as_task)
            self._log(
                c, run, name, "done", "platform", {"text": text, "in_case": bool(run.case_id)}
            )
            return True, step.next
        if isinstance(step, ActionStep):
            return self._action(c, run, name, step)
        if isinstance(step, CheckStep):
            return True, self._check(c, run, name, step)
        if isinstance(step, WindowStep):
            return self._window(c, run, name, step)
        if isinstance(step, ParallelStep | LoopStep | SubflowStep):
            return self._children(c, run, name, step)
        # The others wait for something. The first time sets until when.
        begun = self._last(c, run, name)
        if begun is None or begun["outcome"] not in ("waiting", "answered"):
            minutes = step.minutes if isinstance(step, WaitStep) else step.timeout_minutes
            wake = self._clock() + timedelta(minutes=minutes) if minutes else None
            self._log(c, run, name, "waiting", "platform", {"until": wake})
            c.execute(
                "UPDATE playbook_runs SET status = 'waiting', wake_at = %s WHERE id = %s",
                [wake, run.id],
            )
            return False, ""
        if begun["outcome"] == "answered":
            return True, str(begun["details"]["next"])
        if run.wake_at is None or run.wake_at > self._clock():
            return False, ""
        if isinstance(step, WaitStep):
            self._log(c, run, name, "done", "platform", {})
            return True, step.next
        self._log(c, run, name, "no_answer", "platform", {})
        if isinstance(step, QuestionStep):
            return True, step.on_timeout
        return True, step.on_failure

    def _check(self, c: Any, run: Run, name: str, step: CheckStep) -> str:
        now = self._clock()
        start = now - timedelta(minutes=step.minutes)
        if step.after:
            start = max(start, min(run.started_at, now - timedelta(minutes=1)))
        text = _fill_search(step.query, run.context)
        found = self.cases.logs.extent(LogQuery(range=TimeRange(start=start, end=now), query=text))[
            0
        ]
        hit = found >= step.at_least
        self._log(
            c,
            run,
            name,
            "decided",
            "platform",
            {
                "search": text,
                "from": start,
                "to": now,
                "found": found,
                "next": step.found if hit else step.next,
            },
        )
        return step.found if hit else step.next

    def _window(self, c: Any, run: Run, name: str, step: WindowStep) -> tuple[bool, str]:
        now = self._clock()
        if step.unless and _holds(step.unless, run.context):
            self._log(c, run, name, "done", "platform", {"window": "not waited for"})
            return True, step.next
        opens = next_window(step, now)
        if opens <= now:
            self._log(c, run, name, "done", "platform", {"window": "open"})
            return True, step.next
        last = self._last(c, run, name)
        if last is None or last["outcome"] != "waiting":
            self._log(c, run, name, "waiting", "platform", {"until": opens})
        c.execute(
            "UPDATE playbook_runs SET status = 'waiting', wake_at = %s WHERE id = %s",
            [opens, run.id],
        )
        return False, ""

    def _children(
        self, c: Any, run: Run, name: str, step: ParallelStep | LoopStep | SubflowStep
    ) -> tuple[bool, str]:
        """Begins the runs inside, and goes on when enough of them are over."""
        last = self._last(c, run, name)
        visit = (
            int(last["details"]["visit"])
            if last and last["outcome"] in ("waiting", "pausing")
            else None
        )
        if visit is None:
            row = c.execute(
                "SELECT coalesce(max(visit), 0) + 1 AS n FROM playbook_branches WHERE run_id = %s AND fork = %s",
                [run.id, name],
            ).fetchone()
            visit = int(row["n"]) if row else 1
            return self._begin(c, run, name, step, visit, 1)
        rows = c.execute("SELECT b.name, k.id, k.status, k.result, k.context FROM playbook_branches b JOIN playbook_runs k ON k.id = b.child_id WHERE b.run_id = %s AND b.fork = %s "
                         "AND b.visit = %s ORDER BY b.name", [run.id, name, visit]).fetchall()  # fmt: skip
        details = last["details"] if last else {}
        if last and last["outcome"] == "pausing":
            if run.wake_at and run.wake_at > self._clock():
                return False, ""
            return self._begin(c, run, name, step, visit + 1, int(details["round"]) + 1)
        over = [r for r in rows if r["status"] not in ("running", "waiting")]
        good = [r for r in over if r["status"] == "done"]
        late = run.wake_at is not None and run.wake_at <= self._clock()
        any_ = isinstance(step, ParallelStep) and step.join == "any"
        if not late and not (good if any_ and good else len(over) == len(rows)):
            return False, ""
        # What people answered inside is known afterwards.
        answers = {k: v for r in over for k, v in r["context"].items() if k.startswith("answer.")}
        if answers:
            c.execute(
                "UPDATE playbook_runs SET context = context || %s WHERE id = %s",
                [Jsonb(answers), run.id],
            )
            run.context |= answers
        for row in rows:
            if row not in over:
                self._end_inside(c, row["id"], "The step that began it is over.")
        states = {r["name"]: r["status"] for r in rows}
        if late or not good or (not any_ and len(good) < len(rows)):
            self._log(
                c, run, name, "no_answer" if late else "failed", "platform", {"inside": states}
            )
            if not step.on_failure:
                self._finish(
                    c,
                    run,
                    "failed",
                    f"{step.title}: {'the time is over' if late else 'a part of it failed'}",
                )
                return False, ""
            return True, step.on_failure
        if isinstance(step, LoopStep):
            round_ = int(details["round"])
            if round_ < step.times and not (step.until and _holds(step.until, run.context)):
                if not step.pause_minutes:
                    return self._begin(c, run, name, step, visit + 1, round_ + 1)
                wake = self._clock() + timedelta(minutes=step.pause_minutes)
                self._log(
                    c,
                    run,
                    name,
                    "pausing",
                    "platform",
                    {"visit": visit, "round": round_, "until": wake},
                )
                c.execute(
                    "UPDATE playbook_runs SET status = 'waiting', wake_at = %s WHERE id = %s",
                    [wake, run.id],
                )
                return False, ""
        self._log(c, run, name, "done", "platform", {"inside": states})
        return True, step.next

    def _begin(
        self,
        c: Any,
        run: Run,
        name: str,
        step: ParallelStep | LoopStep | SubflowStep,
        visit: int,
        round_: int,
    ) -> tuple[bool, str]:
        row = c.execute("SELECT definition FROM playbook_runs WHERE id = %s", [run.id]).fetchone()
        definition, version, title, playbook_id = (
            (row or {})["definition"],
            run.version,
            run.name,
            run.playbook_id,
        )
        starts: dict[str, str] = {}
        if isinstance(step, ParallelStep):
            starts = dict(step.branches)
        elif isinstance(step, LoopStep):
            starts = {f"round_{round_}": step.body}
        else:
            other = self.store.named(step.playbook)
            if other is None or other.status != "active":
                raise BadRequestError(f"The playbook {step.playbook} is not in use.")
            above = 0
            at: UUID | None = run.id
            while at is not None:
                found = c.execute(
                    "SELECT parent_id, playbook_id FROM playbook_runs WHERE id = %s", [at]
                ).fetchone()
                above, at = above + 1, found["parent_id"] if found else None
                if above > MAX_DEPTH or (found and found["playbook_id"] == other.id):
                    raise BadRequestError(
                        "A playbook cannot run inside of itself, or more than four deep."
                    )
            definition, version, title, playbook_id = (
                other.data.model_dump(mode="json"),
                other.version,
                other.name,
                other.id,
            )
            starts = {"playbook": other.data.start}
        for branch, start in starts.items():
            child = c.execute(
                "INSERT INTO playbook_runs (playbook_id, name, version, definition, dedupe, context, step, case_id, alert_id, started_by, parent_id) VALUES "
                "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                [playbook_id, title, version, Jsonb(definition), f"inside:{run.id}:{name}:{visit}:{branch}", Jsonb(run.context), start, run.case_id, run.alert_id, run.started_by, run.id]).fetchone()  # fmt: skip
            c.execute(
                "INSERT INTO playbook_branches (run_id, fork, visit, name, child_id) VALUES (%s, %s, %s, %s, %s)",
                [run.id, name, visit, branch, child["id"]],
            )
        minutes = step.timeout_minutes if isinstance(step, ParallelStep) else 0
        wake = self._clock() + timedelta(minutes=minutes) if minutes else None
        self._log(
            c,
            run,
            name,
            "waiting",
            "platform",
            {"visit": visit, "round": round_, "inside": list(starts), "until": wake},
        )
        c.execute(
            "UPDATE playbook_runs SET status = 'waiting', wake_at = %s WHERE id = %s",
            [wake, run.id],
        )
        return False, ""

    def _end_inside(self, c: Any, run_id: UUID, why: str) -> None:
        """Ends a run and everything inside of it. Actions that wait for a decision stay where they are."""
        for row in c.execute(
            "SELECT child_id FROM playbook_branches WHERE run_id = %s", [run_id]
        ).fetchall():
            self._end_inside(c, row["child_id"], why)
        c.execute(
            "UPDATE playbook_runs SET status = 'stopped', result = %s, finished_at = now(), wake_at = NULL WHERE id = %s AND status IN ('running', 'waiting')",
            [why, run_id],
        )

    def _action(self, c: Any, run: Run, name: str, step: ActionStep) -> tuple[bool, str]:
        before = self._last(c, run, name)
        if before is None or before["outcome"] != "asked":
            target = _fill(step.target, run.context)
            if not target or "{" in target:
                raise BadRequestError(f"There is no value for {step.target}.")
            # The place in the run is part of the reason. After a crash in between it is the same, so
            # the action is found and not asked for again.
            at = c.execute(
                "SELECT count(*) AS n FROM playbook_steps WHERE run_id = %s", [run.id]
            ).fetchone()
            reason = (f"Step {name} of playbook {run.name}, version {run.version} "
                      f"(run {run.id}, entry {at['n'] if at else 0})")  # fmt: skip
            known = self.pg.one("SELECT id FROM response_actions WHERE reason = %s", [reason])
            action = self.response.get(known["id"]) if known else self.response.request(
                ActionInput(kind=step.action, target=target, adapter=step.adapter, case_id=run.case_id,
                            alert_id=run.alert_id, parameters=step.parameters, reason=reason),
                run.started_by)  # fmt: skip
            self._log(c, run, name, "asked", "platform", {"status": action.status}, action.id)
        else:
            action = self.response.get(before["action_id"])
        if action.status in ("waiting", "running"):
            c.execute(
                "UPDATE playbook_runs SET status = 'waiting', wake_at = NULL WHERE id = %s",
                [run.id],
            )
            return False, ""
        worked = action.status in ("done", "rolled_back")
        self._log(c, run, name, "done" if worked else action.status, action.decided_by or "platform",
                  {"result": action.result, "mode": action.mode}, action.id)  # fmt: skip
        if worked or step.on_failure:
            return True, step.next if worked else step.on_failure
        self._finish(c, run, "failed", f"{step.title}: {action.status}")
        return False, ""

    def _in_case(self, c: Any, run: Run, text: str, *, as_task: bool) -> None:
        if as_task:
            c.execute("INSERT INTO case_tasks (case_id, title, created_by) VALUES (%s, %s, %s)",
                      [run.case_id, text[:500], f"playbook:{run.name}"])  # fmt: skip
        c.execute("INSERT INTO case_activity (case_id, kind, actor, text, data) VALUES "
                  "(%s, 'note', %s, %s, %s)",
                  [run.case_id, f"playbook:{run.name}", text, Jsonb({"run": str(run.id)})])  # fmt: skip

    def _last(self, c: Any, run: Run, name: str) -> dict[str, Any] | None:
        """The last entry of this visit: an entry of another step in between begins a new one."""
        row = c.execute("SELECT step, outcome, details, action_id FROM playbook_steps WHERE run_id = %s "
                        "ORDER BY id DESC LIMIT 1", [run.id]).fetchone()  # fmt: skip
        return dict(row) if row and row["step"] == name else None

    def _log(self, c: Any, run: Run, step: str, outcome: str, actor: str, details: dict[str, Any],
             action_id: UUID | None = None) -> None:  # fmt: skip
        c.execute("INSERT INTO playbook_steps (run_id, step, outcome, details, actor, action_id) VALUES "
                  "(%s, %s, %s, %s, %s, %s)", [run.id, step, outcome,
                  Jsonb(json.loads(json.dumps(details, default=str))), actor, action_id])  # fmt: skip

    def _finish(self, c: Any, run: Run, status: str, result: str) -> None:
        c.execute("UPDATE playbook_runs SET status = %s, result = %s, finished_at = now(), wake_at = NULL "
                  "WHERE id = %s", [status, result[:1000], run.id])  # fmt: skip

    @staticmethod
    def _read(c: Any, run_id: UUID) -> Run:
        return Run(
            **c.execute(f"SELECT {_RUN} FROM playbook_runs WHERE id = %s", [run_id]).fetchone()
        )

    def tick(self) -> int:
        """Runs whose time has come, and those whose action somebody decided."""
        rows = self.pg.all(
            "SELECT r.id FROM playbook_runs r WHERE r.status = 'running' OR (r.status = 'waiting' AND ("
            "r.wake_at <= %s OR EXISTS (SELECT 1 FROM playbook_steps s JOIN response_actions a "
            "ON a.id = s.action_id WHERE s.run_id = r.id AND s.step = r.step AND s.outcome = 'asked' "
            "AND a.status NOT IN ('waiting', 'running')) OR EXISTS (SELECT 1 FROM playbook_branches b JOIN playbook_runs k "
            "ON k.id = b.child_id WHERE b.run_id = r.id AND b.fork = r.step AND k.finished_at > now() - interval '1 hour') "
            "OR ((r.definition->>'max_hours')::int > 0 AND r.started_at < %s - make_interval(hours => (r.definition->>'max_hours')::int)))) "
            "ORDER BY r.parent_id IS NULL, r.started_at LIMIT 200",
            [self._clock(), self._clock()])  # fmt: skip
        for row in rows:
            self.advance(row["id"])
        return len(rows)

    # --- people and outside systems ---

    def answer(self, run_id: UUID, step: str, answer: str, actor: str, *, is_approver: bool) -> Run:
        with self.pg.tx() as c:
            run, definition = self._waiting(c, run_id, step)
            asked = definition.steps[run.step]
            if not isinstance(asked, QuestionStep) or answer not in asked.answers:
                raise BadRequestError("This is not one of the answers.")
            if asked.needs_approver and not is_approver:
                raise ForbiddenError("This answer needs somebody who may approve actions.")
            self._log(
                c,
                run,
                run.step,
                "answered",
                actor,
                {"answer": answer, "next": asked.answers[answer]},
            )
            c.execute("UPDATE playbook_runs SET context = context || %s WHERE id = %s",
                      [Jsonb({f"answer.{run.step}": answer}), run_id])  # fmt: skip
        return self.advance(run_id)

    def _waiting(self, c: Any, run_id: UUID, step: str) -> tuple[Run, Playbook]:
        row = c.execute(f"SELECT {_RUN}, definition FROM playbook_runs WHERE id = %s FOR UPDATE",
                        [run_id]).fetchone()  # fmt: skip
        if row is None:
            raise NotFoundError("This run does not exist.")
        definition = Playbook(**row.pop("definition"))
        run = Run(**row)
        last = self._last(c, run, run.step)
        if run.status != "waiting" or run.step != step or not last or last["outcome"] != "waiting":
            raise ConflictError("The run does not wait at this step any more.")
        return run, definition

    def token(self, run_id: UUID, step: str) -> str:
        text = f"playbook\0{self.pg.tenant}\0{run_id}\0{step}".encode()
        return hmac.new(self._secret.encode(), text, hashlib.sha256).hexdigest()

    def callback(
        self, run_id: UUID, step: str, token: str, *, worked: bool, text: str
    ) -> dict[str, Any]:
        """The same report twice changes nothing the second time."""
        if not hmac.compare_digest(self.token(run_id, step).encode(), token.encode()):
            raise NotFoundError("This address does not exist.")
        with self.pg.tx() as c:
            try:
                run, definition = self._waiting(c, run_id, step)
            except ConflictError:
                return {"accepted": False, "why": "This step is over already."}
            asked = definition.steps[step]
            if not isinstance(asked, CallbackStep):
                raise NotFoundError("This address does not exist.")
            self._log(c, run, step, "answered", "outside system", {
                "worked": worked, "text": text[:2000],
                "next": asked.next if worked else asked.on_failure})  # fmt: skip
        self.advance(run_id)
        return {"accepted": True}

    def stop(self, run_id: UUID, actor: str, *, compensate: bool) -> Run:
        """Ends a run. What its steps did can be undone, last first, each as an action of its own."""
        with self.pg.tx() as c:
            row = c.execute(f"SELECT {_RUN}, definition FROM playbook_runs WHERE id = %s FOR UPDATE",
                            [run_id]).fetchone()  # fmt: skip
            if row is None:
                raise NotFoundError("This run does not exist.")
            row.pop("definition")
            run = Run(**row)
            if run.status in ("stopped", "compensated"):
                raise ConflictError("This run was stopped already.")
            done = c.execute("WITH RECURSIVE t AS (SELECT %s::uuid AS id UNION ALL SELECT b.child_id FROM playbook_branches b JOIN t ON b.run_id = t.id) "
                             "SELECT s.step, s.action_id FROM playbook_steps s JOIN t ON t.id = s.run_id JOIN playbook_runs r ON r.id = s.run_id WHERE s.outcome = 'done' "
                             "AND s.action_id IS NOT NULL AND (r.definition->'steps'->s.step->>'undo_on_stop')::boolean ORDER BY s.id DESC", [run_id]).fetchall()  # fmt: skip
            self._end_inside(c, run_id, f"Stopped by {actor}.")
            self._log(c, run, run.step, "stopped", actor, {"compensate": compensate})
            self._finish(c, run, "stopped", f"Stopped by {actor}.")
        asked, problems = 0, []
        for item in done if compensate else []:
            try:
                self.response.undo(
                    item["action_id"], f"Run of playbook {run.name} was stopped", actor
                )
                asked += 1
            except AppError as exc:
                problems.append(f"{item['step']}: {exc.message}")
        if compensate:
            text = f"Stopped by {actor}. {asked} actions were asked to be undone." + (
                f" Not possible: {'; '.join(problems)}" if problems else "")  # fmt: skip
            self.pg.run("UPDATE playbook_runs SET status = %s, result = %s WHERE id = %s",
                        ["stopped" if problems else "compensated", text[:1000], run_id])  # fmt: skip
        return self.get(run_id)

    # --- reading ---

    def get(self, run_id: UUID) -> Run:
        row = self.pg.one(f"SELECT {_RUN} FROM playbook_runs WHERE id = %s", [run_id])
        if row is None:
            raise NotFoundError("This run does not exist.")
        return Run(**row)

    def runs(self, status: str = "", limit: int = 100) -> list[Run]:
        return [Run(**r) for r in self.pg.all(
            f"SELECT {_RUN} FROM playbook_runs WHERE parent_id IS NULL AND (%(s)s = '' OR status = %(s)s) "
            "ORDER BY started_at DESC LIMIT %(l)s", {"s": status, "l": limit})]  # fmt: skip

    def detail(self, run_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT definition FROM playbook_runs WHERE id = %s", [run_id])
        steps = self.pg.all("SELECT step, outcome, details, actor, action_id, ts FROM playbook_steps "
                            "WHERE run_id = %s ORDER BY id", [run_id])  # fmt: skip
        run, definition = self.get(run_id), row["definition"] if row else {}
        text = definition.get("steps", {}).get(run.step, {}).get("text", "")
        return {
            "run": run,
            "definition": definition,
            "steps": steps,
            "text": _fill(text, run.context),
            "inside": [dict(r) for r in self.pg.all(
                "SELECT b.fork, b.visit, b.name AS branch, k.id, k.name, k.status, k.step, k.result FROM playbook_branches b JOIN playbook_runs k ON k.id = b.child_id "
                "WHERE b.run_id = %s ORDER BY b.fork, b.visit, b.name", [run_id])],
        }  # fmt: skip

    def check(self, data: Playbook) -> list[dict[str, Any]]:
        """What each action step could do here, before anybody puts the playbook into use."""
        return [{"step": name, "action": step.action, "adapter": step.adapter,
                 "problem": self.response.available(step.adapter) if step.adapter in
                 KINDS[step.action].adapters else f"This action cannot be carried out by {step.adapter}."}
                for name, step in data.steps.items() if isinstance(step, ActionStep)]  # fmt: skip


def _fill(text: str, context: dict[str, Any]) -> str:
    """Puts values into {name}. A value is never read as a template again."""
    return re.sub(r"\{([a-z][a-z0-9_.]{0,60})\}", lambda m: str(context.get(m[1]) or ""), text)


def _fill_search(text: str, context: dict[str, Any]) -> str:
    """Values become quoted words of the search, so a value cannot add a condition of its own."""
    return re.sub(
        r"\{([a-z][a-z0-9_.]{0,60})\}", lambda m: quote(str(context.get(m[1]) or "-")), text
    )


def next_window(step: WindowStep, now: datetime) -> datetime:
    """Now when the window is open, or the moment at which it opens next."""
    zone = ZoneInfo(step.timezone)
    today = now.astimezone(zone).date()
    for back in range(-1, 9):
        day = today + timedelta(days=back)
        if day.weekday() not in step.days:
            continue
        opens = datetime(day.year, day.month, day.day, step.opens, tzinfo=zone)
        last = day if step.closes > step.opens else day + timedelta(days=1)
        closes = datetime(last.year, last.month, last.day, step.closes % 24, tzinfo=zone) + (
            timedelta(days=1) if step.closes == 24 else timedelta(0)
        )
        if closes.astimezone(UTC) > now:
            return max(opens.astimezone(UTC), now) if opens.astimezone(UTC) > now else now
    return now


def _holds(case: Condition, context: dict[str, Any]) -> bool:
    value = str(context.get(case.field) or "")
    wanted = case.value.strip()
    if case.op == "exists":
        return bool(value)
    if case.op == "is":
        return value.lower() == wanted.lower()
    if case.op == "is_not":
        return value.lower() != wanted.lower()
    if case.op == "in":
        return value.lower() in {v.strip().lower() for v in wanted.split(",")}
    if case.op == "contains":
        return bool(wanted) and wanted.lower() in value.lower()
    if value in SEVERITIES and wanted in SEVERITIES:
        return bool(SEVERITIES.index(value) >= SEVERITIES.index(wanted))
    try:
        return float(value) >= float(wanted)
    except ValueError:
        return False


__all__ = ["Action", "Playbook", "PlaybookService", "Run"]
