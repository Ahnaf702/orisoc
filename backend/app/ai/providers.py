"""Provider-agnostic interface to language models.

A provider gets a question and a description of the allowed tables, and returns a
ModelAnswer. It never gets database credentials, a database connection or raw events.
"""

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, Self

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.core.config import Settings
from app.core.errors import UpstreamError

logger = logging.getLogger(__name__)


class ModelAnswer(BaseModel):
    """What a model may return. Anything else is treated as a failed answer."""

    model_config = ConfigDict(extra="ignore")

    kind: Literal["sql", "clarification", "refusal"]
    sql: str = Field(default="", max_length=20_000)
    title: str = Field(default="", max_length=200)
    assumptions: list[str] = Field(default_factory=list, max_length=10)
    question: str = Field(default="", max_length=500)
    options: list[str] = Field(default_factory=list, max_length=6)
    reason: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _complete(self) -> Self:
        required = {"sql": self.sql, "clarification": self.question, "refusal": self.reason}
        if not required[self.kind].strip():
            raise ValueError(f"an answer of kind {self.kind} is incomplete")
        return self


@dataclass(frozen=True)
class Turn:
    question: str
    sql: str = ""
    clarification: str = ""


@dataclass(frozen=True)
class GenerateRequest:
    question: str
    system_prompt: str
    history: list[Turn] = field(default_factory=list)
    # Set on the single retry: the rejected SQL and the rule it broke.
    failed_sql: str = ""
    failure: str = ""


class LLMProvider(Protocol):
    name: str
    model: str
    is_external: bool

    def generate(self, request: GenerateRequest) -> ModelAnswer: ...

    def explain(self, system_prompt: str, payload: str) -> str: ...


_SECRET_PATTERNS = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b\s*(?:is\s+|[:=]\s*)\S+"),
    re.compile(r"\b(?:sk|pk|ghp|gho|xox[abp]|AKIA)[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),
)


def redact(text: str) -> str:
    """Remove emails, keys and card-like numbers that a person typed into a question."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[removed]", text)
    return text


def build_messages(request: GenerateRequest) -> list[dict[str, str]]:
    messages: list[dict[str, str]] = []
    for turn in request.history:
        messages.append({"role": "user", "content": redact(turn.question)})
        reply: dict[str, Any] = (
            {"kind": "sql", "sql": turn.sql}
            if turn.sql
            else {"kind": "clarification", "question": turn.clarification or "Please clarify."}
        )
        messages.append({"role": "assistant", "content": json.dumps(reply)})
    messages.append({"role": "user", "content": redact(request.question)})
    if request.failure:
        messages.append(
            {"role": "assistant", "content": json.dumps({"kind": "sql", "sql": request.failed_sql})}
        )
        messages.append(
            {"role": "user", "content": f"That query was refused: {request.failure} "
             "Return corrected JSON that follows the rules."}
        )  # fmt: skip
    return messages


def parse_answer(text: str) -> ModelAnswer:
    """Read the JSON object from a reply, with or without a code fence around it."""
    start = text.find("{")
    if start == -1:
        raise UpstreamError("The AI provider returned an answer that could not be read.")
    try:
        value, _ = json.JSONDecoder().raw_decode(text[start:])
        return ModelAnswer.model_validate(value)
    except (ValueError, ValidationError, RecursionError) as exc:
        raise UpstreamError("The AI provider returned an answer that could not be read.") from exc


class _HttpProvider:
    is_external = True
    name = ""

    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self.model = settings.ai_model
        self._key = settings.ai_api_key.get_secret_value()
        self._client = httpx.Client(
            base_url=self._base_url(settings).rstrip("/"),
            headers=self._headers(),
            timeout=settings.ai_timeout_seconds,
            transport=transport,
            follow_redirects=False,
        )

    def _base_url(self, settings: Settings) -> str:
        raise NotImplementedError

    def _headers(self) -> dict[str, str]:
        raise NotImplementedError

    def _complete(self, system: str, messages: list[dict[str, str]], *, as_json: bool) -> str:
        raise NotImplementedError

    def _post(self, path: str, body: dict[str, Any]) -> Any:
        try:
            response = self._client.post(path, json=body)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            # The response body can repeat the prompt, so only the status is logged.
            logger.error("ai_provider_http_error", extra={"provider": self.name, "status": status})
            raise UpstreamError(f"The AI provider returned an error (HTTP {status}).") from exc
        except httpx.TimeoutException as exc:
            raise UpstreamError("The AI provider took too long to answer.") from exc
        except (httpx.HTTPError, ValueError) as exc:
            logger.error("ai_provider_failed", extra={"provider": self.name, "error": repr(exc)})
            raise UpstreamError("The AI provider could not be reached.") from exc

    def generate(self, request: GenerateRequest) -> ModelAnswer:
        return parse_answer(
            self._complete(request.system_prompt, build_messages(request), as_json=True)
        )

    def explain(self, system_prompt: str, payload: str) -> str:
        messages = [{"role": "user", "content": payload}]
        return self._complete(system_prompt, messages, as_json=False).strip()[:2000]


class OpenAICompatibleProvider(_HttpProvider):
    """Any server with an OpenAI-style /chat/completions endpoint, hosted or local."""

    name = "openai_compatible"

    def _base_url(self, settings: Settings) -> str:
        return settings.ai_base_url or "https://api.openai.com/v1"

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._key}"} if self._key else {}

    def _complete(self, system: str, messages: list[dict[str, str]], *, as_json: bool) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
        }
        if as_json:
            body["response_format"] = {"type": "json_object"}
        data = self._post("/chat/completions", body)
        try:
            return str(data["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError) as exc:
            raise UpstreamError("The AI provider returned an unexpected response.") from exc


class AnthropicProvider(_HttpProvider):
    name = "anthropic"

    def _base_url(self, settings: Settings) -> str:
        return settings.ai_base_url or "https://api.anthropic.com/v1"

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self._key, "anthropic-version": "2023-06-01"}

    def _complete(self, system: str, messages: list[dict[str, str]], *, as_json: bool) -> str:
        data = self._post(
            "/messages",
            {"model": self.model, "max_tokens": 2048, "system": system, "messages": messages},
        )
        try:
            return "".join(b["text"] for b in data["content"] if b.get("type") == "text")
        except (KeyError, TypeError, AttributeError) as exc:
            raise UpstreamError("The AI provider returned an unexpected response.") from exc


def create_provider(settings: Settings) -> LLMProvider:
    if settings.ai_provider == "openai_compatible":
        return OpenAICompatibleProvider(settings)
    if settings.ai_provider == "anthropic":
        return AnthropicProvider(settings)
    from app.ai.mock_provider import MockProvider

    return MockProvider()
