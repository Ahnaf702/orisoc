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

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.config import Severity
from app.core.errors import AppError, BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Record, Store
from app.siem.alerts import Alert
from app.siem.cases import CaseInput, CaseService
from app.siem.response import KINDS, Action, ActionInput, ResponseService
from app.siem.schema import SEVERITIES

logger = logging.getLogger("playbooks")
STEP = r"^[a-z][a-z0-9_]{0,39}$"
MAX_STEPS = 60
MAX_DONE = 300  # steps of one run, so that a loop ends
Name = Annotated[str, Field(pattern=STEP)]
Next = Annotated[str, Field(pattern=r"^([a-z][a-z0-9_]{0,39})?$")]  # empty: the run ends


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


Step = Annotated[
    ActionStep | QuestionStep | BranchStep | WaitStep | NoteStep | CallbackStep,
    Field(discriminator="type"),
]


class Trigger(BaseModel):
    """Without rules and severity, only people start it."""

    model_config = ConfigDict(extra="forbid")
    rules: list[str] = Field(default_factory=list, max_length=100)
    min_severity: Severity | Literal[""] = ""
    open_case: bool = False  # for an alert that is in no case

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
        reached, left = {self.start}, [self.start]
        while left:
            for target in self.steps[left.pop()].targets():
                if target and target not in reached:
                    reached.add(target)
                    left.append(target)
        if lost := set(self.steps) - reached:
            raise ValueError(f"nothing leads to {sorted(lost)[0]}")
        # A way back is fine when something in it waits. Otherwise it would run without end.
        quick = {n: [t for t in s.targets() if t] for n, s in self.steps.items()
                 if isinstance(s, BranchStep | NoteStep)}  # fmt: skip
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


_RUN = ("id, playbook_id, name, version, status, step, context, wake_at, case_id, alert_id, started_by, "
        "started_at, finished_at, result")  # fmt: skip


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
                if playbook.data.trigger.fits(alert, codes.get(alert.rule_id, "")):
                    count += self.start(
                        playbook, f"playbook:{playbook.name}", alert=alert,
                        case_id=self._case_of(alert, playbook),
                        dedupe=f"{playbook.id}:{alert.id}") is not None  # fmt: skip
        return count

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
                step = Playbook(**definition).steps[run.step]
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
            "AND a.status NOT IN ('waiting', 'running')))) ORDER BY r.started_at LIMIT 200",
            [self._clock()])  # fmt: skip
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
            definition = Playbook(**row.pop("definition"))
            run = Run(**row)
            if run.status in ("stopped", "compensated"):
                raise ConflictError("This run was stopped already.")
            done = c.execute("SELECT step, action_id FROM playbook_steps WHERE run_id = %s AND "
                             "outcome = 'done' AND action_id IS NOT NULL ORDER BY id DESC",
                             [run_id]).fetchall()  # fmt: skip
            self._log(c, run, run.step, "stopped", actor, {"compensate": compensate})
            self._finish(c, run, "stopped", f"Stopped by {actor}.")
        asked, problems = 0, []
        for item in done if compensate else []:
            step = definition.steps.get(item["step"])
            if not isinstance(step, ActionStep) or not step.undo_on_stop:
                continue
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
            f"SELECT {_RUN} FROM playbook_runs WHERE %(s)s = '' OR status = %(s)s "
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
        }

    def check(self, data: Playbook) -> list[dict[str, Any]]:
        """What each action step could do here, before anybody puts the playbook into use."""
        return [{"step": name, "action": step.action, "adapter": step.adapter,
                 "problem": self.response.available(step.adapter) if step.adapter in
                 KINDS[step.action].adapters else f"This action cannot be carried out by {step.adapter}."}
                for name, step in data.steps.items() if isinstance(step, ActionStep)]  # fmt: skip


def _fill(text: str, context: dict[str, Any]) -> str:
    """Puts values into {name}. A value is never read as a template again."""
    return re.sub(r"\{([a-z][a-z0-9_.]{0,60})\}", lambda m: str(context.get(m[1]) or ""), text)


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
