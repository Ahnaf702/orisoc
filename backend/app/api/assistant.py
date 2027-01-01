"""The assistant: conversations about security, and questions that become SQL."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.ai.assistant import AskRequest, AskResponse
from app.ai.soc.model import Answer, Subject
from app.ai.soc.router import EXAMPLES
from app.ai.soc.service import Asker, Conversation, Message
from app.ai.soc.workflows import Decision, Name, Request, StoredDraft
from app.api.deps import Context, require
from app.core.errors import AppError, ForbiddenError, RateLimitedError
from app.services.audit import Outcome

router = APIRouter(prefix="/assistant", tags=["assistant"])
User = Annotated[Context, Depends(require("assistant:use"))]
Wait = Annotated[float, Query(ge=0, le=120, description="Seconds to wait for the answer")]
Question = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=20_000)
]  # fmt: skip

_OUTCOMES: dict[str, Outcome] = {"blocked": "denied", "refused": "denied", "failed": "failure"}


class NewMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: Question


class NewConversation(BaseModel):
    """Without a question it stays empty. The ids say what "this alert" means."""

    model_config = ConfigDict(extra="forbid")
    question: Question | None = None
    alert_id: UUID | None = None
    case_id: UUID | None = None
    chain_id: UUID | None = None
    query: str = Field(default="", max_length=2000)


def _limit(context: Context) -> None:
    services = context.services
    recent = services.audit.count_recent("assistant.", 60, actor_email=context.user.email)
    if recent >= services.settings.ai_requests_per_minute:
        raise RateLimitedError("You have asked many questions in the last minute. Wait a moment.")


@router.get("/info")
def info(context: User) -> dict[str, Any]:
    """Which model answers, what may leave the platform, and what the assistant can use."""
    services, settings = context.services, context.services.settings
    session = services.ai.bound(context.user.email, "info", "question")
    policy = services.ai.policy()
    asker = Asker(context.user.email, frozenset(context.permissions))
    hosted = session.is_external and not session.is_local
    return {
        "provider": session.name, "model": session.model, "is_external": session.is_external,
        "is_local": session.is_local, "shares_aggregates": hosted and policy.share_aggregates,
        "shares_alerts": hosted and policy.share_alerts,
        "shares_events": hosted and policy.share_events, "hides_names": policy.hide_names,
        "max_rows": settings.ai_max_result_rows,
        "timeout_seconds": settings.ai_max_execution_seconds,
        "tables": {t.name: list(t.columns) for t in services.assistant.catalog.tables.values()},
        "tools": [{"name": t.name, "title": t.title, "description": t.description}
                  for t in services.soc_assistant.tools_for(asker)],
        "examples": list(EXAMPLES),
    }  # fmt: skip


@router.post("/ask")
def ask(context: User, request: AskRequest) -> AskResponse:
    """One question about events, orders or logs, answered with a checked SQL query."""
    _limit(context)
    try:
        response = context.services.assistant.ask(request, context.user.email)
    except AppError as exc:
        context.audit("assistant.ask", outcome="failure", question=request.question, error=exc.code)
        raise
    context.audit(
        "assistant.ask", outcome=_OUTCOMES.get(response.status, "success"),
        question=request.question, status=response.status, sql=response.sql,
        rows=len(response.rows), rows_read=response.rows_read, provider=response.provider,
        message=response.message,
    )  # fmt: skip
    return response


# --- conversations -----------------------------------------------------------------------------


@router.get("/conversations")
def list_conversations(context: User) -> list[Conversation]:
    """Your own conversations, the latest first. They hold no messages here."""
    return context.services.soc_assistant.list(context.user.email)


@router.post("/conversations", status_code=201)
def start_conversation(context: User, data: NewConversation, wait: Wait = 0) -> Conversation:
    services = context.services
    subject = Subject(query=data.query)
    title = data.question or "New conversation"
    if data.alert_id and "alerts:read" in context.permissions:
        alert = services.alerts.get(data.alert_id)
        subject.alert_id = alert.id
        title = data.question or alert.title
    if data.case_id and "cases:read" in context.permissions:
        case = services.cases.get(data.case_id)
        subject.case_id, subject.values["case"] = case.id, [str(case.number)]
        title = data.question or f"Case #{case.number}: {case.title}"
    if data.chain_id and "alerts:read" in context.permissions:
        chain = services.chains.get(data.chain_id)
        subject.chain_id, subject.alert_ids = chain.id, chain.alert_ids[:50]
        title = data.question or chain.title
    if data.question:
        _limit(context)
    created = services.soc_assistant.start(context.user.email, title, subject)
    if data.question:
        _ask(context, created, data.question, wait)
    return services.soc_assistant.get(created, context.user.email)


@router.get("/conversations/{conversation_id}")
def read_conversation(context: User, conversation_id: UUID) -> Conversation:
    return context.services.soc_assistant.get(
        conversation_id, context.user.email, frozenset(context.permissions)
    )


@router.delete("/conversations/{conversation_id}", status_code=204)
def delete_conversation(context: User, conversation_id: UUID) -> None:
    context.services.soc_assistant.delete(conversation_id, context.user.email)


@router.post("/conversations/{conversation_id}/messages", status_code=202)
def send_message(context: User, conversation_id: UUID, data: NewMessage, wait: Wait = 0) -> Message:
    """The answer is written in the background. Read the conversation until its last message has
    the status done, or give a time to wait."""
    _limit(context)
    return _ask(context, conversation_id, data.question, wait)


def _ask(context: Context, conversation_id: UUID, question: str, wait: float) -> Message:
    asker = Asker(context.user.email, frozenset(context.permissions))

    def done(answer: Answer) -> None:
        context.audit(
            "assistant.answer", resource=str(conversation_id),
            outcome="success" if answer.status == "done" else "failure",
            question=question[:2000], answer=answer.headline[:2000],
            tools=[s.tool for s in answer.steps], evidence=len(answer.evidence),
            events=sum(len(e.events) for e in answer.evidence), written_by=answer.written_by,
            provider=answer.provider, model=answer.model, ms=answer.duration_ms,
        )  # fmt: skip

    return context.services.soc_assistant.ask(conversation_id, asker, question, done, wait)


# --- workflows -----------------------------------------------------------------------------------


@router.get("/workflows")
def workflows(context: User) -> list[dict[str, Any]]:
    return context.services.workflows.offered(frozenset(context.permissions))


@router.post("/workflows/{name}", status_code=201)
def start_workflow(context: User, name: Name, data: Request) -> StoredDraft:
    """Collects the evidence and writes a draft. Nothing else changes."""
    _limit(context)
    asker = Asker(context.user.email, frozenset(context.permissions))
    offered = {w["name"]: w["allowed"] for w in workflows(context)}
    if not offered[name]:
        raise ForbiddenError("Your role does not allow everything that this workflow reads.")
    draft = context.services.workflows.start(name, data, asker)
    context.audit("assistant.workflow", resource=name, draft=str(draft.id),
                  written_by=draft.content.written_by, abstained=draft.content.abstained)  # fmt: skip
    return draft


@router.get("/drafts")
def drafts(context: User) -> list[StoredDraft]:
    return context.services.workflows.recent(context.user.email)


@router.post("/drafts/{draft_id}/decision")
def decide_draft(context: User, draft_id: UUID, data: Decision) -> StoredDraft:
    found = context.services.workflows.decide(draft_id, data, context.user.email)
    context.audit(
        "assistant.draft", resource=str(draft_id), workflow=found.workflow, status=data.status
    )
    return found


@router.get("/drafts/quality")
def draft_quality(
    context: Annotated[Context, Depends(require("ai:manage"))],
) -> list[dict[str, Any]]:
    """What people did with the drafts. This is the measure for a change of the model."""
    return context.services.workflows.quality()
