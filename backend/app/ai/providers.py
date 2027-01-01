"""Language models behind one interface.

A provider gets a question and a description of the allowed tables, or evidence that was collected
before. It never gets database credentials or a database connection. app/ai/gateway.py decides
which provider is asked, and what it may see.
"""

import json
import logging
import random
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Literal, Protocol, Self
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.core.config import Settings
from app.core.errors import UpstreamError

logger = logging.getLogger(__name__)
Kind = Literal["openai_compatible", "anthropic"]
Messages = list[dict[str, str]]
MAX_WAIT = 10  # seconds between two attempts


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


_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRET_PATTERNS = (
    # The value ends at a quote, so that JSON around it stays readable.
    re.compile(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b\s*(?:is\s+|[:=]\s*)"
        r"[^\s\"\\]+"
    ),
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*-----|$)", re.S),
    re.compile(r"\b(?:sk|pk|ghp|gho|xox[abp]|AKIA)[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
)
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def _hide_card(match: re.Match[str]) -> str:
    """Card numbers have a check digit (Luhn), which tells them from times and other ids."""
    digits = [int(c) for c in match[0] if c.isdigit()][::-1]
    total = sum(digits[::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])
    return match[0] if total % 10 else "[removed]"


def redact_secrets(text: str) -> str:
    """Remove passwords, keys and card-like numbers. No model needs them, not even a local one."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[removed]", text)
    return _CARD.sub(_hide_card, text)


def redact(text: str) -> str:
    """The same for text that leaves the organization, where email addresses go as well."""
    return redact_secrets(_EMAIL.sub("[removed]", text))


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


@dataclass(frozen=True)
class ProviderConfig:
    """How to reach one model. Without a temperature the model uses its own default, because some
    models refuse the parameter."""

    kind: Kind
    model: str
    base_url: str = ""
    key: str = field(default="", repr=False)
    name: str = ""
    is_local: bool = False
    max_tokens: int = 2000
    temperature: float | None = None
    timeout_seconds: float = 30
    retries: int = 0
    json_mode: bool = True
    revision: str = ""  # when given, the answer has to come from this one

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        kind: Kind = "anthropic" if settings.ai_provider == "anthropic" else "openai_compatible"
        return cls(
            kind=kind, model=settings.ai_model, base_url=settings.ai_base_url, name=kind,
            key=settings.ai_api_key.get_secret_value(), is_local=settings.ai_is_local,
            timeout_seconds=settings.ai_timeout_seconds, retries=1,
        )  # fmt: skip


@dataclass(frozen=True)
class Reply:
    text: str
    tokens_in: int = 0
    tokens_out: int = 0
    usage_known: bool = True  # False: the provider did not say how many
    revision: str = ""  # as the provider reports it


class ProviderError(UpstreamError):
    """`is_temporary` means that the same request may work in a moment."""

    def __init__(
        self, message: str, *, is_temporary: bool, wait: float = 0, category: str = "server"
    ) -> None:
        super().__init__(message)
        self.category = category
        self.is_temporary = is_temporary
        self.wait = wait


class _HttpProvider:
    is_external = True  # a language model, and not the built-in rules
    default_url = ""

    def __init__(
        self, config: ProviderConfig, transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:  # fmt: skip
        self.config = config
        self.name = config.name or config.kind
        self.model = config.model
        self._sleep = sleep
        self._client = httpx.Client(
            base_url=(config.base_url or self.default_url).rstrip("/"),
            headers=self._headers(config.key), timeout=config.timeout_seconds,
            transport=transport, follow_redirects=False,
        )  # fmt: skip

    def _headers(self, key: str) -> dict[str, str]:
        raise NotImplementedError

    def _request(self, system: str, messages: Messages, *, as_json: bool, max_tokens: int) -> Reply:
        raise NotImplementedError

    def complete(
        self, system: str, messages: Messages, *, as_json: bool = False, max_tokens: int = 0,
        before_retry: Callable[[], None] | None = None,
    ) -> Reply:  # fmt: skip
        """Ask once, and again after a short wait when the fault may be gone by then. Waits differ a
        little, so that many requests do not come back at the same moment. `before_retry` raises
        when the request is no longer allowed."""
        most = min(max_tokens or self.config.max_tokens, self.config.max_tokens)
        for attempt in range(self.config.retries + 1):
            try:
                return self._request(system, messages, as_json=as_json, max_tokens=most)
            except ProviderError as exc:
                if not exc.is_temporary or attempt == self.config.retries:
                    raise
                if exc.wait > MAX_WAIT:
                    raise  # the provider asked for more time than a person waits
                # The provider's own wish is a minimum.
                pause = exc.wait + random.uniform(0, 1) if exc.wait else (  # noqa: S311  # no secret
                    2.0**attempt * random.uniform(0.5, 1.5))  # noqa: S311  # fmt: skip
                self._sleep(min(pause, MAX_WAIT + 1))
                if before_retry:
                    before_retry()
        raise AssertionError("unreachable")

    def _post(self, path: str, body: dict[str, Any]) -> Any:
        try:
            response = self._client.post(path, json=body)
            if response.is_redirect:
                raise ProviderError(
                    "The AI provider wants to send the request to another address. That was refused.",
                    is_temporary=False, category="address",
                )  # fmt: skip
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            # The response body can repeat the prompt, so only the status is logged.
            logger.error("ai_provider_http_error", extra={"provider": self.name, "status": status})
            limited = status == 429
            raise ProviderError(
                f"The AI provider returned an error (HTTP {status}).",
                is_temporary=status in (408, 429) or status >= 500,
                wait=_wait(exc.response.headers.get("retry-after", "")),
                category="limited"
                if limited
                else "server"
                if status >= 500 or status == 408
                else "refused",
            ) from exc
        except httpx.TimeoutException as exc:
            raise ProviderError(
                "The AI provider took too long to answer.", is_temporary=True, category="timeout"
            ) from exc
        except httpx.HTTPError as exc:
            logger.error("ai_provider_failed", extra={"provider": self.name, "error": repr(exc)})
            raise ProviderError(
                "The AI provider could not be reached.", is_temporary=True, category="unreachable"
            ) from exc
        except ValueError as exc:
            raise ProviderError(
                "The AI provider returned an unexpected response.", is_temporary=False,
                category="malformed",
            ) from exc  # fmt: skip

    def _reply(self, text: str, data: dict[str, Any], tokens_in: str, tokens_out: str) -> Reply:
        """An answer of another revision than the approved one is not used."""
        revision, wanted = str(data.get("model") or ""), self.config.revision
        if wanted and revision and revision != wanted:
            raise ProviderError(
                f"The AI provider answered with {revision[:80]} and not with {wanted}.",
                is_temporary=False, category="revision",
            )  # fmt: skip
        usage = data.get("usage")
        known = isinstance(usage, dict) and isinstance(usage.get(tokens_in), int)
        return Reply(text, _count(usage, tokens_in), _count(usage, tokens_out), known, revision)

    def generate(self, request: GenerateRequest) -> ModelAnswer:
        return parse_answer(
            self.complete(request.system_prompt, build_messages(request), as_json=True).text
        )

    def explain(self, system_prompt: str, payload: str) -> str:
        messages = [{"role": "user", "content": payload}]
        return self.complete(system_prompt, messages).text.strip()


def _wait(header: str) -> float:
    """Retry-After: seconds, or the time from which requests are welcome again."""
    if header.strip().isdigit():
        return float(header)
    try:
        return max(0.0, (parsedate_to_datetime(header) - datetime.now(UTC)).total_seconds())
    except (ValueError, TypeError):
        return 0


def _count(usage: Any, name: str) -> int:
    value = usage.get(name) if isinstance(usage, dict) else None
    return value if isinstance(value, int) and value >= 0 else 0


class OpenAICompatibleProvider(_HttpProvider):
    """Any server with an OpenAI-style /chat/completions endpoint, hosted or local."""

    default_url = "https://api.openai.com/v1"

    def _headers(self, key: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {key}"} if key else {}

    def _request(self, system: str, messages: Messages, *, as_json: bool, max_tokens: int) -> Reply:
        host = urlsplit(str(self._client.base_url)).hostname or ""
        # OpenAI renamed the limit, and other servers know only the old name.
        is_openai = host.endswith((".openai.com", ".openai.azure.com"))
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
            "max_completion_tokens" if is_openai else "max_tokens": max_tokens,
        }
        if self.config.temperature is not None:
            body["temperature"] = self.config.temperature
        if as_json and self.config.json_mode:
            body["response_format"] = {"type": "json_object"}
        data = self._post("/chat/completions", body)
        try:
            text = str(data["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(
                "The AI provider returned an unexpected response.", is_temporary=False,
                category="malformed",
            ) from exc  # fmt: skip
        return self._reply(text, data, "prompt_tokens", "completion_tokens")


class AnthropicProvider(_HttpProvider):
    default_url = "https://api.anthropic.com/v1"

    def _headers(self, key: str) -> dict[str, str]:
        return {"x-api-key": key, "anthropic-version": "2023-06-01"}

    def _request(self, system: str, messages: Messages, *, as_json: bool, max_tokens: int) -> Reply:
        body: dict[str, Any] = {
            "model": self.model, "max_tokens": max_tokens, "system": system,
            "messages": messages,
        }  # fmt: skip
        if self.config.temperature is not None:
            body["temperature"] = min(self.config.temperature, 1)
        data = self._post("/messages", body)
        try:
            text = "".join(b["text"] for b in data["content"] if b.get("type") == "text")
        except (KeyError, TypeError, AttributeError) as exc:
            raise ProviderError(
                "The AI provider returned an unexpected response.", is_temporary=False,
                category="malformed",
            ) from exc  # fmt: skip
        return self._reply(text, data, "input_tokens", "output_tokens")


_KINDS: dict[Kind, type[_HttpProvider]] = {
    "openai_compatible": OpenAICompatibleProvider, "anthropic": AnthropicProvider,
}  # fmt: skip


def open_provider(
    config: ProviderConfig, transport: httpx.BaseTransport | None = None
) -> _HttpProvider:
    return _KINDS[config.kind](config, transport)
