"""Eight tasks of analysts in which a model can help: triage, investigation, hunting plans,
detection engineering, case handling, response guidance, intelligence and exposure, and reports.

Each works the same way. Fixed tools collect the evidence, with the rights of the person. Fixed
rules or a model write a draft in one form: summary, facts with evidence, hypotheses, what is
missing, checks, limits. The server checks every reference before anybody sees it. A draft changes
nothing: a person accepts, edits or rejects it, and what people correct is kept to measure
the next revision.
"""

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field

from app.ai.gateway import AiGateway, Session
from app.ai.soc import writer
from app.ai.soc.model import Answer, Evidence, Subject
from app.ai.soc.router import Call
from app.ai.soc.run import TOOLS, Run
from app.ai.soc.service import Asker, SocAssistant
from app.core.errors import AppError, BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.siem.query import QueryError, parse_query

logger = logging.getLogger(__name__)
Name = Literal["triage", "investigation", "hunt_plan", "detection", "case", "response",
               "intelligence", "report"]  # fmt: skip


class Request(BaseModel):
    """What the work is about. Each workflow says which of these it needs."""

    model_config = ConfigDict(extra="forbid")
    alert: UUID | None = None
    case: int | None = Field(default=None, ge=1)
    user: str = Field(default="", max_length=300)
    host: str = Field(default="", max_length=300)
    address: str = Field(default="", max_length=100)
    technique: str = Field(default="", pattern=r"^(T\d{4}(\.\d{3})?)?$")
    rule: str = Field(default="", max_length=120)
    topic: str = Field(default="", max_length=300)
    indicators: str = Field(default="", max_length=20_000)
    query: str = Field(default="", max_length=2000)
    hours: int = Field(default=168, ge=1, le=24 * 90)


class Item(BaseModel):
    text: str
    refs: list[str] = []


class Draft(BaseModel):
    """The same form for every workflow, whoever wrote it."""

    summary: str
    facts: list[Item] = []
    hypotheses: list[Item] = []
    missing: list[str] = []
    checks: list[Item] = []
    limits: list[str] = []
    searches: list[str] = []  # hunting and detection: valid searches to start from
    evidence: list[Evidence] = []
    abstained: bool = False  # too little evidence to say anything
    removed: int = 0  # sentences that the evidence did not support
    tools: list[str] = []
    written_by: Literal["rules", "model"] = "rules"
    provider: str = "mock"
    model: str = "built-in rules"
    prompt_version: str = ""
    note: str = ""


class StoredDraft(BaseModel):
    id: UUID
    workflow: Name
    subject: str
    content: Draft
    provider: str
    model: str
    status: Literal["open", "accepted", "edited", "rejected"]
    created_by: str
    created_at: datetime
    decided_by: str
    decided_at: datetime | None
    correction: str
    reason: str


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["accepted", "edited", "rejected"]
    correction: str = Field(default="", max_length=20_000)
    reason: str = Field(default="", max_length=1000)


@dataclass(frozen=True)
class Workflow:
    title: str
    task: str  # the question for the model
    permissions: tuple[str, ...]
    plan: Callable[[Request], list[Call]]


def _subject(r: Request) -> dict[str, Any]:
    found = {"alert": str(r.alert) if r.alert else "", "case": r.case, "user": r.user,
             "host": r.host, "address": r.address, "query": r.query}  # fmt: skip
    return {k: v for k, v in found.items() if v}


def _need(r: Request, *names: str) -> None:
    if not any(getattr(r, n) for n in names):
        raise BadRequestError(f"Name one of these: {', '.join(names)}.")


def _triage(r: Request) -> list[Call]:
    _need(r, "alert")
    about = {"alert": str(r.alert), "related": True}
    return [Call("investigate_alert", about), Call("affected", about)]


def _investigation(r: Request) -> list[Call]:
    _need(r, "alert", "case", "user", "host", "address")
    about = {**_subject(r), "hours": r.hours}
    calls = [Call("timeline", about), Call("affected", about)]
    for kind in ("user", "host", "address"):
        if value := getattr(r, kind):
            calls.append(
                Call("investigate_entity", {"kind": kind, "value": value, "hours": r.hours})
            )
    if r.alert:
        calls.append(Call("investigate_alert", {"alert": str(r.alert)}))
    return calls


def _hunt(r: Request) -> list[Call]:
    _need(r, "technique", "topic")
    what = {k: v for k, v in (("topic", r.topic), ("technique", r.technique)) if v}
    calls = [Call("hunt", {**what, "hours": r.hours}), Call("log_sources", {})]
    if r.technique:
        calls.append(Call("attack_techniques", {"techniques": [r.technique]}))
    return calls


def _detection(r: Request) -> list[Call]:
    _need(r, "rule", "technique", "query")
    calls = []
    if r.rule:
        calls.append(Call("explain_rule", {"rule": r.rule}))
    if r.technique:
        calls.append(Call("attack_techniques", {"techniques": [r.technique]}))
    if r.query:
        calls.append(Call("search_events", {"query": r.query, "hours": r.hours}))
        calls.append(Call("group_events", {"query": r.query, "hours": r.hours}))
    return [*calls, Call("attack_coverage", {})]


def _case(r: Request) -> list[Call]:
    _need(r, "case")
    return [Call("summarize_case", {"case": r.case}), Call("timeline", {"case": r.case})]


def _response(r: Request) -> list[Call]:
    _need(r, "alert", "case")
    about = _subject(r)
    topic = r.topic or "containment"
    return [Call("affected", about), Call("summarize_case" if r.case else "investigate_alert", about),
            Call("search_documents", {"topic": topic})]  # fmt: skip


def _intelligence(r: Request) -> list[Call]:
    _need(r, "indicators", "address", "topic")
    calls = []
    if r.indicators or r.address:
        text = r.indicators or r.address
        calls.append(Call("extract_indicators", {"text": text, "hours": r.hours}))
    return [*calls, Call("assess_assets", {}), Call("risky_entities", {})]


def _report(r: Request) -> list[Call]:
    return [Call("briefing", {"hours": r.hours}), Call("posture", {}), Call("log_sources", {})]


_READ = ("assistant:use", "alerts:read", "logs:read")
WORKFLOWS: dict[Name, Workflow] = {
    "triage": Workflow("Alert triage", "Is this alert likely harmful, and how urgent is it? Say what "
                       "speaks for and against it.", _READ, _triage),
    "investigation": Workflow("Investigation", "What happened, in which order, and who or what is "
                              "affected?", _READ, _investigation),
    "hunt_plan": Workflow("Hunting plan", "How should an analyst hunt for this here? Which searches "
                          "found something, and which logs are missing for it?",
                          ("assistant:use", "logs:read", "sources:read", "alerts:read"), _hunt),
    "detection": Workflow("Detection engineering", "What should a rule for this wait for, which "
                          "harmless events would it also find, and what is not covered?",
                          ("assistant:use", "detections:read", "logs:read", "alerts:read"), _detection),
    "case": Workflow("Case handling", "Summarize the case for the next shift: what is known, what is "
                     "open, and what comes next.", ("assistant:use", "cases:read", *_READ[1:]), _case),
    "response": Workflow("Response guidance", "Which steps would contain this, with which side "
                         "effects, and what has to be checked before? Every step needs the approval "
                         "of a person.", ("assistant:use", "cases:read", *_READ[1:]), _response),
    "intelligence": Workflow("Intelligence and exposure", "Were these indicators seen here, and which "
                             "assets are exposed?",
                             ("assistant:use", "intel:read", "logs:read", "assets:read", "behavior:read"),
                             _intelligence),
    "report": Workflow("Management report", "Report the state of security to managers: what "
                       "changed, what is at risk, and what has to be decided.",
                       ("assistant:use", "soc:read", "alerts:read", "sources:read"), _report),
}  # fmt: skip


class WorkflowService:
    def __init__(self, pg: Postgres, gateway: AiGateway, assistant: SocAssistant) -> None:
        self.pg, self.gateway, self.assistant = pg, gateway, assistant

    @staticmethod
    def offered(permissions: frozenset[str]) -> list[dict[str, Any]]:
        return [{"name": name, "title": w.title, "task": w.task,
                 "allowed": set(w.permissions) <= permissions} for name, w in WORKFLOWS.items()]  # fmt: skip

    def start(self, name: Name, request: Request, asker: Asker) -> StoredDraft:
        workflow = WORKFLOWS[name]
        run = Run(permissions=asker.permissions, subject=Subject())
        answer = Answer(status="working", question=workflow.task)
        began = time.perf_counter()
        calls = [c for c in workflow.plan(request) if c.tool in TOOLS]
        self.assistant._execute(calls, asker, run, answer, "rules", None)
        draft = self._by_rules(workflow, run, answer)
        if not draft.abstained:
            self._by_model(name, workflow, run, draft, asker)
        draft.searches = _searches(run)
        draft.tools = [s.tool for s in answer.steps]
        logger.info("workflow", extra={"workflow": name, "written_by": draft.written_by,
                                       "seconds": round(time.perf_counter() - began, 1)})  # fmt: skip
        return self._keep(name, request, draft, asker)

    @staticmethod
    def _by_rules(workflow: Workflow, run: Run, answer: Answer) -> Draft:
        def items(kind: str, most: int) -> list[Item]:
            return [Item(text=s.text, refs=s.refs) for s in run.statements if s.kind == kind][:most]

        facts = [i for i in items("fact", 30) if i.refs]
        failed = [f"{s.title}: {s.error}" for s in answer.steps if s.error]
        empty = [s.title for s in answer.steps if not s.error and not s.evidence]
        missing = [*failed, *(f"{title} found nothing." for title in empty)]
        if not facts and not run.evidence:
            return Draft(
                summary="There is not enough evidence to say anything about this.", missing=missing,
                limits=[s.text for s in run.statements if s.kind == "limit"], abstained=True,
                note="No model was asked, because there is nothing that it could rely on.",
            )  # fmt: skip
        return Draft(
            summary=" ".join(run.headlines) or f"{workflow.title}: see the facts below.",
            facts=facts, hypotheses=items("hypothesis", 6), checks=items("advice", 10),
            missing=missing, limits=[s.text for s in run.statements if s.kind == "limit"][:8],
            evidence=run.evidence,
        )  # fmt: skip

    def _by_model(
        self, name: Name, workflow: Workflow, run: Run, draft: Draft, asker: Asker
    ) -> None:  # fmt: skip
        """Replaces the text when a model may see the evidence and its answer stands the check."""
        ids = [e.link or f"{e.kind}:{e.title}"[:200] for e in run.evidence]
        model: Session | None = None
        with_events = False
        for shared in ("events", "alerts"):
            model = self.gateway.bound(asker.email, f"workflow: {name}", shared, ids)
            if model.shares:
                with_events = shared == "events"
                break
        if model is None or not model.is_external:
            return
        if not model.shares:
            draft.note = "Written by fixed rules. No model is approved for this kind of data."
            return
        names = writer.pseudonyms(run.names, is_on=model.hide_names)
        try:
            written = writer.write(
                model, workflow.task, run, [], names, with_events=with_events,
                hidden=frozenset(self.gateway.policy().hidden_fields), may_call=False)  # fmt: skip
        except (AppError, writer.UnusableError) as exc:
            draft.note = ("Written by fixed rules, because the language model gave no usable answer: "
                          f"{writer.failure(exc)}")  # fmt: skip
            return

        def items(kind: str) -> list[Item]:
            return [Item(text=s.text, refs=s.refs) for s in written.statements if s.kind == kind]

        draft.summary, draft.removed = written.headline, written.removed
        draft.facts, draft.hypotheses = items("fact"), items("hypothesis")
        draft.checks = items("advice") or draft.checks
        draft.written_by, draft.provider, draft.model = "model", model.name, model.model
        draft.prompt_version = sha256(writer.ANSWER_PROMPT.encode()).hexdigest()[:12]
        draft.note = "Written by a language model. The server checked every reference."

    # --- drafts ------------------------------------------------------------------------------

    def _keep(self, name: Name, request: Request, draft: Draft, asker: Asker) -> StoredDraft:
        about = {**_subject(request), "technique": request.technique, "rule": request.rule,
                 "topic": request.topic}  # fmt: skip
        subject = (
            ", ".join(f"{k} {v}" for k, v in about.items() if v)[:300] or f"{request.hours} hours"
        )
        row = self.pg.one(
            "INSERT INTO ai_drafts (workflow, subject, content, provider, model, created_by) "
            "VALUES (%s, %s, %s, %s, %s, %s) RETURNING *",
            [name, subject, Json(json.loads(draft.model_dump_json())), draft.provider, draft.model,
             asker.email],
        )  # fmt: skip
        return self._read(row)

    @staticmethod
    def _read(row: dict[str, Any] | None) -> StoredDraft:
        if row is None:
            raise NotFoundError("This draft does not exist.")
        return StoredDraft(**{k: v for k, v in row.items() if k != "tenant"})

    def get(self, draft_id: UUID) -> StoredDraft:
        return self._read(self.pg.one("SELECT * FROM ai_drafts WHERE id = %s", [draft_id]))

    def recent(self, actor: str, limit: int = 50) -> list[StoredDraft]:
        """The person's own drafts: they can hold what another role may not see."""
        rows = self.pg.all("SELECT * FROM ai_drafts WHERE created_by = %s ORDER BY created_at DESC "
                           "LIMIT %s", [actor, limit])  # fmt: skip
        return [self._read(r) for r in rows]

    def decide(self, draft_id: UUID, data: Decision, actor: str) -> StoredDraft:
        if data.status == "edited" and not data.correction.strip():
            raise BadRequestError("Write what should have been there.")
        if data.status == "rejected" and not data.reason.strip():
            raise BadRequestError("Say what is wrong with it.")
        row = self.pg.one(
            "UPDATE ai_drafts SET status = %s, correction = %s, reason = %s, decided_by = %s, "
            "decided_at = now() WHERE id = %s AND status = 'open' AND created_by = %s RETURNING *",
            [data.status, data.correction, data.reason, actor, draft_id, actor],
        )  # fmt: skip
        if row is None:
            self.get(draft_id)
            raise ConflictError("Somebody decided about this draft already, or it is not yours.")
        return self._read(row)

    def quality(self, days: int = 90) -> list[dict[str, Any]]:
        """How often people could use the drafts, by workflow and model. Few decisions say little."""
        rows = self.pg.all(
            "SELECT workflow, provider, model, count(*) AS drafts, "
            "count(*) FILTER (WHERE status <> 'open') AS decided, "
            "count(*) FILTER (WHERE status = 'accepted') AS accepted, "
            "count(*) FILTER (WHERE status = 'edited') AS edited, "
            "count(*) FILTER (WHERE status = 'rejected') AS rejected, "
            "count(*) FILTER (WHERE (content->>'abstained')::boolean) AS abstained, "
            "sum((content->>'removed')::int) AS removed FROM ai_drafts "
            "WHERE created_at > now() - make_interval(days => %s) GROUP BY 1, 2, 3 ORDER BY 1, 4 DESC",
            [days],
        )  # fmt: skip
        return [dict(r) for r in rows]


def _searches(run: Run) -> list[str]:
    """Searches behind the evidence. Each one is read again, so what is offered here works."""
    found: list[str] = []
    for item in run.evidence:
        if not item.query or item.query in found:
            continue
        try:
            parse_query(item.query)
        except QueryError:
            continue
        found.append(item.query)
    return found[:12]
