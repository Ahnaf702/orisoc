"""Conversations with the assistant: from the question of a person to a stored answer."""

import contextlib
import logging
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from psycopg.types.json import Json
from pydantic import BaseModel, ValidationError

from app.ai.gateway import AiGateway, Session
from app.ai.soc import router, writer
from app.ai.soc.model import Answer, Statement, Step, Subject
from app.ai.soc.reading import Reading, read
from app.ai.soc.router import Call, Plan
from app.ai.soc.run import TOOLS, Run, Tool
from app.ai.soc.tools import EventTools, Services
from app.ai.soc.tools_cases import CaseTools
from app.ai.soc.tools_overview import OverviewTools
from app.core.errors import AppError, BadRequestError, NotFoundError
from app.core.postgres import Postgres

logger = logging.getLogger(__name__)
MAX_ROUNDS = 2  # how often a model may ask for more evidence
STALE = 15 * 60  # seconds after which an answer that never came counts as failed


@dataclass(frozen=True)
class Asker:
    email: str
    permissions: frozenset[str]


class Message(BaseModel):
    id: int
    ts: datetime
    role: str
    text: str = ""
    answer: Answer | None = None


class Conversation(BaseModel):
    id: UUID
    title: str
    created_at: datetime
    updated_at: datetime
    subject: Subject = Subject()
    messages: list[Message] = []


class Toolbox(EventTools, CaseTools, OverviewTools):
    """All tools. One object serves all requests, because the tools keep nothing."""


class SocAssistant:
    def __init__(
        self, pg: Postgres, gateway: AiGateway, services: Services, pool: ThreadPoolExecutor
    ) -> None:
        self.pg = pg
        self.gateway = gateway
        self.services = services
        self.toolbox = Toolbox(services)
        self.pool = pool

    def tools_for(self, asker: Asker) -> list[Tool]:
        return [t for t in TOOLS.values() if set(t.permissions) <= asker.permissions]

    # --- one answer ---

    def answer(
        self, asker: Asker, question: str, subject: Subject | None = None,
        history: Iterable[dict[str, Any]] = (), progress: Callable[[Answer], None] | None = None,
    ) -> Answer:  # fmt: skip
        started = time.perf_counter()
        subject = subject or Subject()
        reading = read(question)
        before: dict[str, Any] = {"alert_ids": [], "query": "", "start": None, "end": None}
        run = Run(now=reading.now, permissions=asker.permissions,
                  subject=subject.model_copy(deep=True, update=before))  # fmt: skip
        answer = Answer(status="working", question=question)
        self._find_names(reading, run)
        self._find_id(reading, subject)

        chosen_by = "rules"
        plan = router.plan(reading, subject)
        failure = ""
        if plan is None:
            plan, failure = self._plan_with_model(asker, reading, subject, list(history), run)
            chosen_by = "model" if plan else "rules"
        if plan is None:
            plan = self._last_resort(asker, reading)
        if plan.question:
            return self._ask_back(answer, plan, asker, subject, started)

        self._execute(plan.calls, asker, run, answer, chosen_by, progress)
        if chosen_by == "rules":
            self._say_what_was_not_read(reading, plan, run)
        self._write(asker, question, run, answer, progress, may_call=chosen_by == "model")
        if failure and answer.written_by == "rules":
            answer.note = " ".join(filter(None, [answer.note, failure]))
        answer.subject = self._next_subject(run, subject, question)
        answer.status = "done"
        answer.duration_ms = round((time.perf_counter() - started) * 1000)
        return answer

    @staticmethod
    def _say_what_was_not_read(reading: Reading, plan: router.Plan, run: Run) -> None:
        if reading.unread_time and any("hours" in c.arguments for c in plan.calls):
            run.limit(
                "The time in the question was not understood, so the usual period was used. "
                'Write it as "last 6 hours", "since Monday 8:00" or "on 2026-12-20".'
            )
        if any(c.tool in ("search_events", "suspicious_logons") for c in plan.calls):
            for name in router.unknown_names(reading)[:3]:
                run.limit(f'No user or computer named "{name}" was seen in the last 30 days, so '
                          "the search leaves this word out.")  # fmt: skip

    def _find_names(self, reading: Reading, run: Run) -> None:
        """Words that are names of users or computers here, without "user" or "host" before."""
        for kind, values in (("user", reading.users), ("host", reading.hosts),
                             ("ip", reading.ips), ("domain", reading.domains)):  # fmt: skip
            run.know(kind, *values)
        words = [w for w in reading.words if w not in reading.ips][:40]
        if reading.query or not words:
            return
        logs = self.services.logs
        rows = logs.db.query(
            f"SELECT groupUniqArrayIf(10)(entity, kind = 'user'), "
            f"groupUniqArrayIf(10)(entity, kind = 'host') FROM {logs.db.analytics}.entity_hourly "
            "WHERE hour > now() - INTERVAL 30 DAY AND (entity IN {words:Array(String)} "
            "OR (kind = 'host' AND splitByChar('.', entity)[1] IN {words:Array(String)}))",
            {"words": words},
        ).rows
        users, hosts = rows[0] if rows else ([], [])
        reading.users = list(dict.fromkeys([*reading.users, *users]))
        # "dc01" means dc01.corp.example when that is the name in the logs.
        short = {h.partition(".")[0] for h in hosts} - set(hosts)
        reading.hosts = [h for h in dict.fromkeys([*reading.hosts, *hosts]) if h not in short]
        reading.users = [u for u in reading.users if u not in hosts or u in users]
        run.know("user", *users)
        run.know("host", *hosts)

    def _find_id(self, reading: Reading, subject: Subject) -> None:
        """An id in a question can be of an alert, a case, an attack chain or an event. An alert
        can also be named by its title in quotes."""
        if not reading.ids:
            if reading.quoted and reading.has("alerts?"):
                page = self.services.alerts.page(page_size=1, search=reading.quoted, sort="risk")
                reading.ids = [a.id for a in page.alerts]
            return
        wanted = reading.ids[0]
        try:
            self.services.alerts.get(wanted)
            return
        except NotFoundError:
            pass
        try:
            reading.case_number = self.services.cases.get(wanted).number
        except NotFoundError:
            try:
                chain = self.services.chains.get(wanted)
                subject.alert_ids = chain.alert_ids
            except NotFoundError:
                reading.query = f"event_id:{wanted}"
        reading.ids = []

    def _plan_with_model(
        self, asker: Asker, reading: Reading, subject: Subject, history: list[dict[str, Any]],
        run: Run,
    ) -> tuple[Plan | None, str]:  # fmt: skip
        model = self.gateway.bound(asker.email, "assistant: choose tools", "question")
        if not model.shares:
            return None, ""
        names = {**subject.values}
        for kind, values in run.names.items():
            names[kind] = [*names.get(kind, []), *values]
        shown = {k: v for k, v in subject.model_dump(mode="json").items() if v}
        try:
            calls, question = writer.choose(
                model, reading.original, self.tools_for(asker), history, shown,
                writer.pseudonyms(names, is_on=model.hide_names and not model.is_local),
            )  # fmt: skip
        except (AppError, writer.UnusableError) as exc:
            logger.warning("assistant_plan_failed", extra={"error": writer.failure(exc)})
            return None, "The language model could not choose a search."
        if calls:
            return Plan(calls), ""
        return (Plan(question=question), "") if question else (None, "")

    def _last_resort(self, asker: Asker, reading: Reading) -> Plan:
        """The translator from questions to SQL knows more questions than the rules here."""
        if "assistant:use" in asker.permissions and len(reading.original) >= 3 and (
            reading.has(r"events?|orders?|revenue|users?|sessions?|errors?|requests?|latency|logs?")
        ):  # fmt: skip
            return Plan([Call("ask_data", {"question": reading.original[:1000]})])
        return Plan(question="I did not understand this. Name an alert, a case, a user, a computer "
                    "or an address, or try one of these questions.",
                    options=list(router.EXAMPLES))  # fmt: skip

    def _ask_back(
        self, answer: Answer, plan: Plan, asker: Asker, subject: Subject, started: float
    ) -> Answer:
        answer.headline = plan.question
        answer.suggestions = plan.options
        if not plan.options and "alerts:read" in asker.permissions:
            page = self.services.alerts.page(page_size=4, sort="risk",
                                             status=["new", "investigating"])  # fmt: skip
            answer.suggestions = [f"Investigate alert {a.id} ({a.title})" for a in page.alerts]
        answer.status, answer.subject = "done", subject
        answer.provider, answer.model = "mock", "built-in rules"
        answer.duration_ms = round((time.perf_counter() - started) * 1000)
        return answer

    def _execute(
        self, calls: list[Call], asker: Asker, run: Run, answer: Answer, chosen_by: Any,
        progress: Callable[[Answer], None] | None,
    ) -> None:  # fmt: skip
        for call in calls:
            tool = TOOLS[call.tool]
            run.calls.append(call)
            step = Step(tool=tool.name, title=tool.title, chosen_by=chosen_by)
            answer.steps.append(step)
            if progress:
                progress(answer)
            started, before = time.perf_counter(), len(run.evidence)
            missing = [p for p in tool.permissions if p not in asker.permissions]
            try:
                if missing:
                    raise BadRequestError(f"Your role does not allow this ({', '.join(missing)}).")
                arguments = _arguments(tool, call.arguments)
                step.arguments = arguments.model_dump(mode="json", exclude_defaults=True)
                tool.work(self.toolbox, run, arguments)
            except ValidationError as exc:
                error = exc.errors()[0]
                step.error = f"{error['loc'][0] if error['loc'] else 'arguments'}: {error['msg']}"
            except AppError as exc:
                step.error = exc.message
            step.duration_ms = round((time.perf_counter() - started) * 1000)
            step.evidence = [e.ref for e in run.evidence[before:]]
            if step.error:
                run.limit(f"{tool.title} did not work: {step.error}")

    def _write(
        self, asker: Asker, question: str, run: Run, answer: Answer,
        progress: Callable[[Answer], None] | None, *, may_call: bool,
    ) -> None:  # fmt: skip
        """The plans of the fixed rules are complete. A model may miss something in its own."""
        self._write_by_rules(run, answer)
        if not run.evidence:
            return
        model: Session = self.gateway.bound(asker.email, "assistant: write the answer", "events")
        with_events = model.shares
        if not with_events:
            model = self.gateway.bound(asker.email, "assistant: write the answer", "alerts")
        if not model.is_external:
            return
        if not model.shares:
            answer.note = (
                "Written by fixed rules. The AI policy does not let the results go to a "
                "language model."
            )
            return
        if progress:
            answer.steps.append(Step(tool="write", title="Write the answer", chosen_by="rules"))
            progress(answer)
            answer.steps.pop()
        policy, tools = self.gateway.policy(), self.tools_for(asker)
        rounds = MAX_ROUNDS if may_call else 0
        done = [(c.tool, c.arguments) for c in run.calls]
        for attempt in range(rounds + 1):
            names = writer.pseudonyms(run.names, is_on=model.hide_names)
            try:
                written = writer.write(
                    model, question, run, tools, names, with_events=with_events,
                    hidden=frozenset(policy.hidden_fields), may_call=attempt < rounds,
                    done=done,
                )  # fmt: skip
            except (AppError, writer.UnusableError) as exc:
                logger.warning("assistant_model_failed", extra={"error": writer.failure(exc)})
                self._write_by_rules(run, answer)
                answer.note = ("Written by fixed rules, because the language model gave no usable "
                               f"answer: {writer.failure(exc)}")  # fmt: skip
                return
            if not written.calls:
                break
            self._execute(written.calls, asker, run, answer, "model", progress)
            done += [(c.tool, c.arguments) for c in written.calls]
        else:
            return
        answer.headline, answer.evidence = written.headline, run.evidence
        limits = [s for s in run.statements if s.kind == "limit"]
        answer.statements = [*written.statements, *limits]
        answer.written_by, answer.is_local = "model", model.is_local
        answer.provider, answer.model = model.name, model.model
        answer.note = "Written by a language model from the evidence below." + (
            f" {written.removed} sentences that the evidence does not support were removed."
            if written.removed else ""
        )  # fmt: skip

    @staticmethod
    def _write_by_rules(run: Run, answer: Answer) -> None:
        failed = [s.error for s in answer.steps if s.error]
        answer.headline = " ".join(run.headlines) or (
            f"This did not work. {failed[0]}" if failed else "I found nothing for this question."
        )
        order = ("fact", "hypothesis", "advice", "limit")
        most = {"fact": 60, "hypothesis": 6, "advice": 10, "limit": 6}
        statements: list[Statement] = []
        for kind in order:
            statements += [s for s in run.statements if s.kind == kind][: most[kind]]
        answer.statements, answer.evidence = statements, run.evidence
        answer.suggestions = run.suggestions[:4]
        answer.written_by, answer.is_local = "rules", True
        answer.provider, answer.model = "mock", "built-in rules"

    @staticmethod
    def _next_subject(run: Run, before: Subject, question: str) -> Subject:
        """What "these" and "this" mean in the next question."""
        after = run.subject
        after.values = {k: v[:20] for k, v in run.names.items() if v}
        if after.case_id and (number := before.values.get("case")):
            after.values.setdefault("case", number)
        for item in run.evidence:
            if item.kind == "case" and after.case_id and item.link.endswith(str(after.case_id)):
                after.values["case"] = [item.title.split(":")[0].rpartition("#")[2]]
        if after.is_empty:
            after = before
        after.question = question[:300]
        return after

    # --- conversations ---

    def list(self, owner: str, limit: int = 50) -> list[Conversation]:
        rows = self.pg.all(
            "SELECT id, title, created_at, updated_at FROM conversations WHERE owner = %s "
            "ORDER BY updated_at DESC LIMIT %s", [owner, limit],
        )  # fmt: skip
        return [Conversation(**r) for r in rows]

    def get(
        self, conversation_id: UUID, owner: str, permissions: frozenset[str] | None = None
    ) -> Conversation:
        """Conversations belong to one person. Nobody else can read them here. An answer that used
        something this person may no longer see is not shown again."""
        row = self.pg.one(
            "SELECT id, title, created_at, updated_at, subject FROM conversations "
            "WHERE id = %s AND owner = %s", [conversation_id, owner],
        )  # fmt: skip
        if row is None:
            raise NotFoundError("This conversation does not exist.")
        found = Conversation(**row)
        found.messages = [self._message(r) for r in self.pg.all(
            "SELECT id, ts, role, content FROM messages WHERE conversation_id = %s ORDER BY id",
            [conversation_id],
        )]  # fmt: skip
        if permissions is not None:
            for message in found.messages:
                if message.answer and not _still_allowed(message.answer, permissions):
                    message.answer = Answer(
                        status="done", question=message.answer.question,
                        headline="Your role does not allow the data of this answer any more.",
                    )  # fmt: skip
        return found

    @staticmethod
    def _message(row: dict[str, Any]) -> Message:
        message = Message(id=row["id"], ts=row["ts"], role=row["role"])
        if row["role"] == "user":
            message.text = row["content"].get("text", "")
            return message
        message.answer = Answer(**row["content"])
        age = (datetime.now(UTC) - row["ts"]).total_seconds()
        if message.answer.status == "working" and age > STALE:
            message.answer.status = "failed"
            message.answer.headline = "This answer was interrupted. Ask again."
        return message

    def start(self, owner: str, title: str, subject: Subject) -> UUID:
        row = self.pg.one(
            "INSERT INTO conversations (owner, title, subject) VALUES (%s, %s, %s) RETURNING id",
            [owner, " ".join(title.split())[:120], Json(subject.model_dump(mode="json"))],
        )  # fmt: skip
        return UUID(str(row["id"])) if row else UUID(int=0)

    def delete(self, conversation_id: UUID, owner: str) -> None:
        if not self.pg.run("DELETE FROM conversations WHERE id = %s AND owner = %s",
                           [conversation_id, owner]):  # fmt: skip
            raise NotFoundError("This conversation does not exist.")

    def ask(
        self, conversation_id: UUID, asker: Asker, question: str,
        done: Callable[[Answer], None], wait: float = 0,
    ) -> Message:  # fmt: skip
        """Stores the question, and answers it in the background. A slow local model can need
        minutes, so the caller reads the message again until it is done."""
        conversation = self.get(conversation_id, asker.email, frozenset(asker.permissions))
        if any(m.answer and m.answer.status == "working" for m in conversation.messages[-2:]):
            raise BadRequestError("The last answer is not finished yet.")
        history = _history(conversation.messages)
        pending = Answer(status="working", question=question)
        with self.pg.tx() as cursor:
            cursor.execute(
                "INSERT INTO messages (conversation_id, role, content) VALUES (%s, 'user', %s)",
                [conversation_id, Json({"text": question})],
            )
            row = cursor.execute(
                "INSERT INTO messages (conversation_id, role, content) "
                "VALUES (%s, 'assistant', %s) RETURNING id, ts, role, content",
                [conversation_id, Json(pending.model_dump(mode="json"))],
            ).fetchone()
            cursor.execute("UPDATE conversations SET updated_at = now() WHERE id = %s",
                           [conversation_id])  # fmt: skip
        if row is None:
            raise NotFoundError("This conversation does not exist.")
        message_id = int(row["id"])

        def save(answer: Answer) -> None:
            self.pg.run("UPDATE messages SET content = %s WHERE id = %s",
                        [Json(answer.model_dump(mode="json")), message_id])  # fmt: skip

        def work() -> None:
            try:
                answer = self.answer(asker, question, conversation.subject, history, save)
            except Exception as exc:
                logger.exception("assistant_failed")
                text = exc.message if isinstance(exc, AppError) else "Something went wrong."
                answer = Answer(status="failed", question=question, headline=text)
            else:
                self.pg.run(
                    "UPDATE conversations SET subject = %s WHERE id = %s",
                    [Json(answer.subject.model_dump(mode="json")), conversation_id],
                )
            save(answer)
            done(answer)

        future = self.pool.submit(work)
        if wait:
            with contextlib.suppress(TimeoutError):
                future.result(timeout=wait)
        stored = self.pg.one("SELECT id, ts, role, content FROM messages WHERE id = %s",
                             [message_id])  # fmt: skip
        return self._message(stored or row)


def _arguments(tool: Tool, given: dict[str, Any]) -> BaseModel:
    """Optional arguments that do not fit are left out: a model may write "all" for a number."""
    try:
        return tool.arguments.model_validate(given)
    except ValidationError as exc:
        wrong = {str(e["loc"][0]) for e in exc.errors() if e["loc"]}
        needed = {n for n, f in tool.arguments.model_fields.items() if f.is_required()}
        if not wrong or wrong & needed:
            raise
        return tool.arguments.model_validate({k: v for k, v in given.items() if k not in wrong})


def _still_allowed(answer: Answer, permissions: frozenset[str]) -> bool:
    if any(e.needs and e.needs not in permissions for e in answer.evidence):
        return False
    used = {s.tool for s in answer.steps if not s.error and s.tool in TOOLS}
    return all(p in permissions for tool in used for p in TOOLS[tool].permissions)


def _history(messages: list[Message]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for message in messages[-6:]:
        if message.role == "user":
            found.append({"question": message.text[:500]})
        elif message.answer and found:
            found[-1]["tools"] = [s.tool for s in message.answer.steps]
    return found
