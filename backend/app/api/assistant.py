from typing import Annotated, Any

from fastapi import APIRouter, Depends

from app.ai.assistant import AskRequest, AskResponse
from app.api.deps import Context, require
from app.core.errors import AppError, RateLimitedError
from app.services.audit import Outcome

router = APIRouter(prefix="/assistant", tags=["assistant"])
User = Annotated[Context, Depends(require("assistant:use"))]

_OUTCOMES: dict[str, Outcome] = {"blocked": "denied", "refused": "denied", "failed": "failure"}


@router.get("/info")
def info(context: User) -> dict[str, Any]:
    assistant, settings = context.services.assistant, context.services.settings
    return {
        "provider": assistant.provider.name,
        "model": assistant.provider.model,
        "is_external": assistant.provider.is_external,
        "shares_aggregates": assistant.provider.is_external and settings.ai_share_aggregates,
        "max_rows": settings.ai_max_result_rows,
        "timeout_seconds": settings.ai_max_execution_seconds,
        "tables": {table.name: list(table.columns) for table in assistant.catalog.tables.values()},
    }


@router.post("/ask")
def ask(context: User, request: AskRequest) -> AskResponse:
    settings, audit = context.services.settings, context.services.audit
    recent = audit.count_recent("assistant.ask", 60, actor_email=context.user.email)
    if recent >= settings.ai_requests_per_minute:
        raise RateLimitedError("You have asked many questions in the last minute. Wait a moment.")
    try:
        response = context.services.assistant.ask(request)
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
