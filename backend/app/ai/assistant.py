"""Question in, checked SQL and an explained result out."""

import logging
import math
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.catalog import build_catalog
from app.ai.explain import ChartHint, chart_hint, explain
from app.ai.gateway import bind, may_share
from app.ai.prompts import EXPLAIN_PROMPT, explain_payload, sql_system_prompt
from app.ai.providers import GenerateRequest, LLMProvider, ModelAnswer, Turn, redact
from app.ai.sql_guard import GuardedQuery, SqlGuard, SqlRejectedError
from app.core.clickhouse import Database, Result
from app.core.config import Settings
from app.core.errors import AppError, QueryFailedError
from app.services.event_schemas import SchemaRegistry

logger = logging.getLogger(__name__)

Status = Literal["answered", "clarification", "refused", "blocked", "failed"]


class HistoryTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(max_length=1000)
    sql: str = Field(default="", max_length=8000)
    clarification: str = Field(default="", max_length=1000)


class AskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    question: str = Field(min_length=3, max_length=1000)
    history: list[HistoryTurn] = Field(default_factory=list, max_length=6)


class Clarification(BaseModel):
    question: str
    options: list[str]


class AskResponse(BaseModel):
    status: Status
    question: str
    provider: str
    model: str
    title: str = ""
    explanation: str = ""
    explained_by: Literal["", "local", "model"] = ""
    assumptions: list[str] = []
    sql: str = ""
    columns: list[str] = []
    types: list[str] = []
    rows: list[list[Any]] = []
    truncated: bool = False
    chart: ChartHint | None = None
    elapsed_ms: float = 0
    rows_read: int = 0
    clarification: Clarification | None = None
    message: str = ""


class AssistantService:
    def __init__(
        self, db: Database, provider: Any, registry: SchemaRegistry, settings: Settings
    ) -> None:
        self.db = db
        self.provider = provider  # the gateway, or one LLMProvider
        self.registry = registry
        self.settings = settings
        self.catalog = build_catalog(db.analytics)
        self.guard = SqlGuard(self.catalog, settings.ai_max_result_rows)

    def ask(self, request: AskRequest, actor: str = "") -> AskResponse:
        model: LLMProvider = bind(self.provider, actor, "question to SQL", "question")
        response = AskResponse(
            status="failed", question=request.question, provider=model.name, model=model.model
        )
        generate = GenerateRequest(
            question=request.question,
            system_prompt=sql_system_prompt(
                self.catalog, self.registry.all(), self.settings.ai_max_result_rows
            ),
            history=[Turn(**t.model_dump()) for t in request.history],
        )
        # One retry: models often fix a query when they are told which rule it broke.
        for attempt in (1, 2):
            answer = model.generate(generate)
            response.provider, response.model = model.name, model.model
            if answer.kind != "sql":
                return self._without_sql(response, answer)
            response.title, response.assumptions = answer.title, answer.assumptions
            response.sql = answer.sql
            failure = self._try(response, request.question, answer.sql, actor)
            if failure is None or attempt == 2 or not model.is_external:
                return response
            generate = GenerateRequest(
                question=generate.question, system_prompt=generate.system_prompt,
                history=generate.history, failed_sql=answer.sql, failure=failure,
            )  # fmt: skip
        return response

    @staticmethod
    def _without_sql(response: AskResponse, answer: ModelAnswer) -> AskResponse:
        response.sql = ""
        if answer.kind == "clarification":
            response.status = "clarification"
            response.clarification = Clarification(question=answer.question, options=answer.options)
        else:
            response.status = "refused"
            response.message = answer.reason
        return response

    def _try(self, response: AskResponse, question: str, sql: str, actor: str) -> str | None:
        """Check, run and explain. Returns why it failed, or None."""
        try:
            guarded = self.guard.check(sql)
        except SqlRejectedError as exc:
            logger.warning("assistant_sql_blocked", extra={"reason": str(exc)})
            response.status = "blocked"
            response.message = f"The generated query was not run. {exc}"
            return str(exc)
        response.sql = guarded.display_sql
        try:
            result = self.db.query(guarded.sql, account="ai")
        except QueryFailedError as exc:
            response.status = "failed"
            response.message = "ClickHouse could not run this query. Rephrase the question."
            code = (exc.details or {}).get("clickhouse_code")
            return f"ClickHouse could not run it (error code {code})."
        self._fill(response, question, guarded, result, actor)
        return None

    def _fill(
        self, response: AskResponse, question: str, guarded: GuardedQuery, result: Result,
        actor: str,
    ) -> None:  # fmt: skip
        rows = [[_plain(v) for v in row] for row in result.rows]
        response.status = "answered"
        response.message = ""
        response.columns, response.types, response.rows = result.columns, result.types, rows
        response.truncated = len(rows) >= guarded.limit and guarded.limit == self.guard.max_rows
        response.elapsed_ms, response.rows_read = result.elapsed_ms, result.rows_read
        response.chart = chart_hint(
            result.columns, result.types, rows, aggregate_only=guarded.aggregate_only
        )
        response.explanation = explain(
            result.columns, result.types, rows, aggregate_only=guarded.aggregate_only
        )
        response.explained_by = "local"
        # Only small aggregates may reach a model, and only when that is turned on.
        if guarded.aggregate_only and not guarded.names_entities and 0 < len(rows) <= 50:
            model = bind(self.provider, actor, "explain a result", "aggregates")
            if may_share(model, self.settings.ai_share_aggregates):
                self._explain_with_model(model, response, question)

    @staticmethod
    def _explain_with_model(model: LLMProvider, response: AskResponse, question: str) -> None:
        payload = explain_payload(redact(question), response.title, response.columns, response.rows)
        try:
            text = model.explain(EXPLAIN_PROMPT, payload)
        except AppError:
            return  # keep the local explanation
        if text:
            response.explanation, response.explained_by = text[:2000], "model"


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, tuple):
        return [_plain(v) for v in value]
    return value
