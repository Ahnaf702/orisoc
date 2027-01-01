"""The only way to a language model.

For each request the gateway decides which models may see this kind of data, asks them in the order
of their priority, and records what was sent and what came back. When no model may be asked or none
answers, the callers go on with fixed rules, so no feature depends on a provider.

What may leave is one policy per tenant. Without one, the settings of the server count.
"""

import json
import logging
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from hashlib import sha256
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import urlsplit
from uuid import UUID

import re2
from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.ai.controls import (
    ApprovalInput,
    BlockedError,
    Failure,
    Places,
    Purpose,
    Shared,
    Terms,
    check_address,
    check_approval,
    cost,
    estimate,
    purpose_of,
)
from app.ai.privacy import Outbound, OutboundFilter
from app.ai.providers import (
    MAX_WAIT,
    GenerateRequest,
    Kind,
    LLMProvider,
    Messages,
    ModelAnswer,
    ProviderConfig,
    Reply,
    build_messages,
    open_provider,
    parse_answer,
    redact,
    redact_secrets,
)
from app.core.config import Settings
from app.core.errors import (
    AppError,
    BadRequestError,
    ConflictError,
    NotFoundError,
    RateLimitedError,
    UpstreamError,
)
from app.core.postgres import Postgres
from app.siem.schema import FIELDS

logger = logging.getLogger(__name__)

MAX_LOGGED = 200_000  # characters
PAUSE = 60  # seconds without requests to a provider that just failed
NAMES = ("user", "target_user", "host", "src_ip", "dst_ip", "host_ip", "domain")

Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80,
                           pattern=r"^[^\x00-\x1f]+$")]  # fmt: skip


class AiPolicyInput(BaseModel):
    """What may leave the platform. Hosted models see only what is turned on here. Models that run
    inside the organization see everything that an answer needs."""

    model_config = ConfigDict(extra="forbid")
    use_models: bool = True
    allow_external: bool = True
    share_aggregates: bool = False
    share_alerts: bool = False
    share_events: bool = False
    # Messages, command lines, notes and other texts that anybody can write anything into.
    share_free_text: bool = False
    hide_names: bool = True
    # People, projects and other words that must not leave, apart from those that OriSOC knows.
    protected_words: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=3,
                                                           max_length=100)]] = Field(
        default_factory=list, max_length=500
    )  # fmt: skip
    hidden_fields: list[str] = Field(default_factory=list, max_length=60)
    patterns: list[Annotated[str, StringConstraints(min_length=2, max_length=300)]] = Field(
        default_factory=list, max_length=30
    )
    max_requests_per_hour: int = Field(default=0, ge=0, le=100_000)  # 0 means no limit
    max_tokens_per_day: int = Field(default=0, ge=0, le=1_000_000_000)
    max_cost_per_month: Decimal = Field(default=Decimal(0), ge=0, le=10_000_000)
    # The record of a request always has its size and its hash. The texts themselves are kept for
    # hosted models, where the record shows what left, and for local ones only when asked for.
    keep_texts: Literal["never", "hosted", "always"] = "hosted"
    keep_log_days: int = Field(default=90, ge=1, le=3650)
    keep_conversations_days: int = Field(default=90, ge=1, le=3650)

    @field_validator("patterns")
    @classmethod
    def _patterns(cls, values: list[str]) -> list[str]:
        for value in values:
            try:
                re2.compile(value)
            except re2.error as exc:
                raise ValueError(f"{value} is not a valid expression") from exc
            if re2.compile(value).match(""):
                raise ValueError(f"{value} also matches nothing, so it would match everywhere")
        return values

    @field_validator("hidden_fields")
    @classmethod
    def _hidden(cls, values: list[str]) -> list[str]:
        if unknown := [v for v in values if v not in FIELDS]:
            raise ValueError(f"{unknown[0]} is not a field of events")
        return sorted(set(values))

    def allows(self, shared: Shared, *, is_local: bool) -> bool:
        if not self.use_models:
            return False
        if is_local:
            return True
        return self.allow_external and {
            "question": True, "aggregates": self.share_aggregates,
            "alerts": self.share_alerts, "events": self.share_events,
        }[shared]  # fmt: skip


class AiPolicy(AiPolicyInput):
    updated_by: str = ""
    updated_at: datetime | None = None
    is_default: bool = False


class ProviderInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    kind: Kind
    base_url: str = Field(default="", max_length=500)
    model: Name
    credential: str = Field(default="", max_length=100)
    is_local: bool = False
    priority: int = Field(default=10, ge=1, le=1000)
    max_tokens: int = Field(default=2000, ge=50, le=200_000)
    temperature: float | None = Field(default=None, ge=0, le=2)
    timeout_seconds: int = Field(default=60, ge=1, le=600)
    retries: int = Field(default=1, ge=0, le=5)
    json_mode: bool = True
    is_enabled: bool = True
    revision: str = Field(default="", max_length=120)  # an answer of another one is not used
    region: str = Field(default="", max_length=80)
    context_tokens: int = Field(default=0, ge=0, le=10_000_000)  # 0: not known
    concurrency: int = Field(default=4, ge=1, le=200)
    requests_per_minute: int = Field(default=0, ge=0, le=100_000)  # 0: no limit
    price_in: Decimal = Field(default=Decimal(0), ge=0, le=100_000)  # for a million tokens
    price_out: Decimal = Field(default=Decimal(0), ge=0, le=100_000)
    budget_month: Decimal = Field(
        default=Decimal(0), ge=0, le=10_000_000, decimal_places=2
    )  # 0: no limit

    @field_validator("base_url")
    @classmethod
    def _url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value:
            return value
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("an address starts with https:// or http://")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("put the key in a credential, not in the address")
        # The address where clouds hand out keys to whoever asks.
        if parts.hostname in ("169.254.169.254", "metadata.google.internal", "fd00:ec2::254"):
            raise ValueError("this address is not a language model")
        return value


class ProviderInfo(ProviderInput):
    id: UUID | None = None  # none for the provider from the settings of the server
    updated_by: str = "server settings"
    updated_at: datetime | None = None
    paused_until: datetime | None = None
    last_error: str = ""
    data_class: Shared | Literal[""] = ""
    purposes: list[Purpose] = Field(default_factory=list)
    terms: Terms = Field(default_factory=Terms)
    approved_by: str = ""
    approved_at: datetime | None = None
    approved_until: datetime | None = None
    cost_month: Decimal = Decimal(0)


class LogEntry(BaseModel):
    id: int
    ts: datetime
    actor: str
    purpose: str
    provider: str
    model: str
    is_local: bool
    shared: Shared
    outcome: str
    duration_ms: int
    tokens_in: int
    tokens_out: int
    revision: str = ""
    prompt_version: str = ""
    decision: str = ""
    failure: str = ""
    cost: Decimal = Decimal(0)
    usage_known: bool = True
    evidence: list[str] = Field(default_factory=list)
    request: str = ""
    response: str = ""


class Credentials(Protocol):
    def value(self, name: str) -> str | None: ...


# Kept in ai_provider_rules, which version 0.5 does not read.
_RULES = ("revision", "region", "context_tokens", "concurrency", "requests_per_minute", "price_in",
          "price_out", "budget_month")  # fmt: skip
_PROVIDERS = (
    f"SELECT p.*, {', '.join(f'r.{n}' for n in _RULES)}, r.data_class, r.purposes, r.terms, r.approved_by, "
    "r.approved_at, r.approved_until, r.approved_for FROM ai_providers p LEFT JOIN ai_provider_rules r "
    "ON r.provider_id = p.id"
)


def _approved_for(p: ProviderInput) -> str:
    """An approval is for one model at one address."""
    parts = (p.kind, p.base_url, p.model, p.revision, p.region, p.is_local)
    return sha256(json.dumps(parts).encode()).hexdigest()


def _provider(row: dict[str, Any]) -> ProviderInfo:
    found = ProviderInfo(
        **{k: v for k, v in row.items() if v is not None and k not in ("tenant", "approved_for")}
    )
    if found.approved_by and row["approved_for"] != _approved_for(found):
        found.approved_by, found.approved_at, found.approved_until = "", None, None
    return found


def stored_providers(pg: Postgres) -> list[ProviderInfo]:
    """The providers of a tenant with their approvals. One from .env is not among them."""
    rows = pg.all(f"{_PROVIDERS} ORDER BY p.priority, lower(p.name)")
    return [_provider(r) for r in rows]


@dataclass
class _Health:
    until: float = 0  # time.monotonic() until which others are asked first
    error: str = ""
    is_closed: bool = False  # the provider itself asked for this pause


@dataclass(frozen=True)
class _Candidate:
    config: ProviderConfig
    rules: ProviderInfo
    credential: str = ""
    priority: int = 10

    @property
    def key(self) -> str:
        return self.config.name


@dataclass
class _State:
    read_at: float = 0
    policy: AiPolicy = field(default_factory=AiPolicy)
    candidates: list[_Candidate] = field(default_factory=list)
    clients: dict[tuple[ProviderConfig, str], Any] = field(default_factory=dict)


class AiGateway:
    def __init__(
        self, pg: Postgres, settings: Settings, credentials: Credentials, transport: Any = None,
        known_names: Callable[[], dict[str, list[str]]] | None = None,
    ) -> None:  # fmt: skip
        self.pg = pg
        self.settings = settings
        self.credentials = credentials
        self.known_names = known_names  # from accounts and logs, which are not in PostgreSQL
        self._transport = transport  # for tests
        self.names = OutboundFilter(self._directory)
        self._state = _State()
        self._health: dict[str, _Health] = {}
        self._places = Places()
        self._lock = threading.Lock()

    # --- settings ---

    def _refresh(self) -> _State:
        """Settings are read again after five seconds, so that all processes follow a change."""
        with self._lock:
            if time.monotonic() - self._state.read_at > 5 or not self._state.read_at:
                self._state = replace(
                    self._state, read_at=time.monotonic(), policy=self._read_policy(),
                    candidates=self._read_candidates(),
                )  # fmt: skip
            return self._state

    def changed(self) -> None:
        self._state.read_at = 0
        self.names.forget()

    def _read_policy(self) -> AiPolicy:
        row = self.pg.one("SELECT settings, updated_by, updated_at FROM ai_policy")
        if row:
            known = {k: v for k, v in row["settings"].items() if k in AiPolicyInput.model_fields}
            return AiPolicy(**known, updated_by=row["updated_by"], updated_at=row["updated_at"])
        return AiPolicy(
            share_aggregates=self.settings.ai_share_aggregates,
            share_alerts=self.settings.ai_share_alert_context,
            share_events=self.settings.ai_share_events, is_default=True,
        )  # fmt: skip

    def _read_candidates(self) -> list[_Candidate]:
        found = [
            _Candidate(self._config(p), p, p.credential, p.priority)
            for p in self._stored() if p.is_enabled
        ]  # fmt: skip
        if self.settings.ai_provider != "mock":
            found.append(
                _Candidate(
                    ProviderConfig.from_settings(self.settings), self._from_server(), priority=1001
                )
            )
        return sorted(found, key=lambda c: c.priority)

    def _stored(self) -> list[ProviderInfo]:
        return stored_providers(self.pg)

    def _one(self, provider_id: UUID) -> ProviderInfo:
        row = self.pg.one(f"{_PROVIDERS} WHERE p.id = %s", [provider_id])
        if row is None:
            raise NotFoundError("This provider does not exist.")
        return _provider(row)

    def _from_server(self) -> ProviderInfo:
        """Whoever can write the settings of the server decided for this provider. What it may see
        is still up to the policy."""
        c = ProviderConfig.from_settings(self.settings)
        return ProviderInfo(
            name=c.name, kind=c.kind, base_url=c.base_url, model=c.model, is_local=c.is_local,
            priority=1000, timeout_seconds=round(c.timeout_seconds) or 1, retries=c.retries,
            data_class="events", approved_by="server settings",
            approved_until=datetime(2099, 1, 1, tzinfo=UTC),
        )  # fmt: skip

    @staticmethod
    def _config(p: ProviderInput) -> ProviderConfig:
        return ProviderConfig(
            kind=p.kind, model=p.model, base_url=p.base_url, name=p.name, is_local=p.is_local,
            max_tokens=p.max_tokens, temperature=p.temperature, timeout_seconds=p.timeout_seconds,
            retries=p.retries, json_mode=p.json_mode, revision=p.revision,
        )  # fmt: skip

    def policy(self) -> AiPolicy:
        return self._refresh().policy

    def save_policy(self, data: AiPolicyInput, actor: str) -> AiPolicy:
        self.pg.run(
            "INSERT INTO ai_policy (settings, updated_by) VALUES (%s, %s) ON CONFLICT (tenant) "
            "DO UPDATE SET settings = excluded.settings, updated_by = excluded.updated_by, "
            "updated_at = now()", [Json(data.model_dump(mode="json")), actor],
        )  # fmt: skip
        self.changed()
        return self.policy()

    def providers(self) -> list[ProviderInfo]:
        found = self._stored()
        if self.settings.ai_provider != "mock":
            found.append(self._from_server())
        spent = self._spent()
        for provider in found:
            provider.cost_month = spent.get(provider.name, Decimal(0))
            if (health := self._health.get(provider.name)) and health.error:
                provider.last_error = health.error
                left = health.until - time.monotonic()
                if left > 0:
                    provider.paused_until = datetime.fromtimestamp(time.time() + left, UTC)
        return found

    def save_provider(
        self, data: ProviderInput, actor: str, provider_id: UUID | None = None
    ) -> ProviderInfo:
        if self.settings.ai_provider != "mock" and data.name == self.settings.ai_provider:
            raise ConflictError("The provider in the settings of the server has this name.")
        if data.credential and self.credentials.value(data.credential) is None:
            raise BadRequestError(f"There is no credential named {data.credential}.")
        if data.kind == "openai_compatible" and data.is_local and not data.base_url:
            raise BadRequestError("Give the address of the local server, for example "
                                  "http://ollama:11434/v1.")  # fmt: skip
        check_address(data.base_url, is_local=data.is_local)
        values = {**data.model_dump(), "updated_by": actor}
        names, rules = [n for n in values if n not in _RULES], [n for n in values if n in _RULES]
        with self.pg.tx() as c:
            if provider_id:
                row = c.execute(
                    f"UPDATE ai_providers SET {', '.join(f'{n} = %({n})s' for n in names)}, "
                    "updated_at = now() WHERE id = %(id)s RETURNING id", {**values, "id": provider_id},
                ).fetchone()  # fmt: skip
            else:
                row = c.execute(
                    f"INSERT INTO ai_providers ({', '.join(names)}) "
                    f"VALUES ({', '.join(f'%({n})s' for n in names)}) RETURNING id", values,
                ).fetchone()  # fmt: skip
            if row is None:
                raise NotFoundError("This provider does not exist.")
            # The approval stays, and counts only for the model and address that it was given for.
            c.execute(
                f"INSERT INTO ai_provider_rules (provider_id, {', '.join(rules)}) VALUES (%(id)s, "
                f"{', '.join(f'%({n})s' for n in rules)}) ON CONFLICT (provider_id) DO UPDATE SET "
                f"{', '.join(f'{n} = excluded.{n}' for n in rules)}", {**values, "id": row["id"]},
            )  # fmt: skip
        self._health.pop(data.name, None)
        self.changed()
        return self._one(row["id"])

    def approve(self, provider_id: UUID, data: ApprovalInput, actor: str) -> ProviderInfo:
        now = datetime.now(UTC)
        until = data.until if data.until.tzinfo else data.until.replace(tzinfo=UTC)
        if not now < until <= now + timedelta(days=366):
            raise BadRequestError("An approval ends within a year.")
        if data.terms.training == "yes" and data.data_class != "question":
            raise BadRequestError(
                "This provider trains with what it gets, so it can only be approved for questions."
            )
        found = self._one(provider_id)
        self.pg.run(
            "INSERT INTO ai_provider_rules (provider_id, data_class, purposes, terms, approved_by, "
            "approved_at, approved_until, approved_for) VALUES (%s, %s, %s, %s, %s, now(), %s, %s) "
            "ON CONFLICT (provider_id) DO UPDATE SET data_class = excluded.data_class, "
            "purposes = excluded.purposes, terms = excluded.terms, approved_by = excluded.approved_by, "
            "approved_at = now(), approved_until = excluded.approved_until, "
            "approved_for = excluded.approved_for",
            [provider_id, data.data_class, list(data.purposes), Json(data.terms.model_dump()), actor,
             until, _approved_for(found)],
        )  # fmt: skip
        self.changed()
        return self._one(provider_id)

    def revoke(self, provider_id: UUID) -> str:
        """Counts for requests that wait for a second attempt too."""
        name = self._one(provider_id).name
        self.pg.run(
            "UPDATE ai_provider_rules SET approved_by = '', approved_at = NULL, approved_until = NULL, "
            "approved_for = '' WHERE provider_id = %s", [provider_id])  # fmt: skip
        self.changed()
        return name

    def delete_provider(self, provider_id: UUID) -> str:
        row = self.pg.one("DELETE FROM ai_providers WHERE id = %s RETURNING name", [provider_id])
        if row is None:
            raise NotFoundError("This provider does not exist.")
        self.changed()
        return str(row["name"])

    # --- requests ---

    def bound(
        self, actor: str, purpose: str, shared: Shared, evidence: Sequence[str] = ()
    ) -> "Session":
        """`evidence` are the ids of what the request is about, for the record."""
        return Session(self, actor, purpose, shared, evidence)

    def _permit(self, candidate: _Candidate, purpose: str, shared: Shared) -> str:
        """Why this request may go to this model, with the settings as they are now."""
        state = self._refresh()
        if not state.policy.allows(shared, is_local=candidate.config.is_local):
            raise BlockedError(
                "policy", f"The policy does not share {shared} with {candidate.key}."
            )
        current = next((c for c in state.candidates if c.key == candidate.key), None)
        if current is None or current.config != candidate.config:
            raise BlockedError("policy", f"{candidate.key} was changed or turned off.")
        return check_approval(current.rules, purpose_of(purpose), shared)

    def candidates(self, shared: Shared, purpose: str = "assistant") -> list[_Candidate]:
        """The models that may see this. One that just failed is asked after the others."""
        state = self._refresh()
        now = time.monotonic()
        allowed = []
        for candidate in state.candidates:
            try:
                self._permit(candidate, purpose, shared)
            except BlockedError:
                continue
            allowed.append(candidate)
        return sorted(allowed, key=lambda c: self._health.get(c.key, _Health()).until > now)

    def clean(self, text: str, *, is_local: bool, used: Outbound | None = None) -> str:
        """The last check before a text is sent, whatever the callers did before."""
        policy = self.policy()
        text = redact_secrets(text) if is_local else redact(text)
        for pattern in policy.patterns:
            text = re2.sub(pattern, "[removed]", text)
        if is_local:
            return text
        used = used if used is not None else Outbound()
        if policy.hide_names:
            return self.names.hide(text, used, free_text=policy.share_free_text)
        return text if policy.share_free_text else self.names.without_free_text(text)

    def _directory(self) -> dict[str, Iterable[str]]:
        """The names of this tenant: accounts, people, computers and own domains."""
        found: dict[str, list[str]] = {"account": [], "person": [], "computer": [], "domain": []}
        for row in self.pg.all(
            "SELECT name, owner FROM assets ORDER BY criticality DESC, last_seen DESC NULLS LAST "
            "LIMIT 20000"
        ):
            found["computer"].append(row["name"])
            found["person"].append(row["owner"])
        if self.known_names:
            for kind, values in self.known_names().items():
                found.setdefault(kind, []).extend(values)
        found["domain"] += [d for d in self.settings.intel_internal_domains.split(",") if "." in d]
        found["person"] += self.policy().protected_words
        return dict(found)

    def _client(self, candidate: _Candidate) -> Any:
        key = candidate.config.key
        if candidate.credential:
            key = self.credentials.value(candidate.credential) or ""
        config = replace(candidate.config, key=key)
        with self._lock:
            client = self._state.clients.get((candidate.config, key))
            if client is None:
                client = open_provider(config, self._transport)
                self._state.clients[(candidate.config, key)] = client
        return client

    def _check_limits(self) -> None:
        policy = self.policy()
        if not policy.max_requests_per_hour and not policy.max_tokens_per_day:
            return
        row = self.pg.one(
            "SELECT count(*) FILTER (WHERE ts > now() - interval '1 hour') AS requests, "
            "coalesce(sum(tokens_in + tokens_out), 0) AS tokens FROM ai_log "
            "WHERE ts > now() - interval '1 day'"
        )
        if row and policy.max_requests_per_hour and (
            row["requests"] >= policy.max_requests_per_hour
        ):  # fmt: skip
            raise RateLimitedError("The hourly limit for requests to language models is reached.")
        if row and policy.max_tokens_per_day and row["tokens"] >= policy.max_tokens_per_day:
            raise RateLimitedError("The daily limit of tokens for language models is reached.")

    def _spent(self) -> dict[str, Decimal]:
        """The cost of this month for each provider."""
        rows = self.pg.all(
            "SELECT provider, sum(cost) AS cost FROM ai_log WHERE cost > 0 "
            "AND ts >= date_trunc('month', now()) GROUP BY provider")  # fmt: skip
        return {r["provider"]: r["cost"] for r in rows}

    def _check_provider(self, candidate: _Candidate, size: int, max_tokens: int) -> None:
        """The limits of one provider. They count what was sent, also by other processes."""
        rules = candidate.rules
        health = self._health.get(candidate.key)
        if health and health.is_closed and health.until > time.monotonic():
            raise BlockedError("paused", f"{rules.name} asked for a pause.")
        if rules.context_tokens and size + max_tokens > rules.context_tokens:
            raise BlockedError("too_large", f"The request is too large for {rules.name}.")
        if rules.requests_per_minute:
            row = self.pg.one(
                "SELECT count(*) AS n FROM ai_log WHERE provider = %s AND duration_ms > 0 "
                "AND ts > now() - interval '1 minute'", [rules.name])  # fmt: skip
            if row and row["n"] >= rules.requests_per_minute:
                raise BlockedError("rate", f"{rules.name} got its requests for this minute.")
        limit = self.policy().max_cost_per_month
        if rules.budget_month or limit:
            spent = self._spent()
            # What this request can cost at most counts already.
            most = cost(rules.price_in, rules.price_out, size, max_tokens)
            if rules.budget_month and spent.get(rules.name, Decimal(0)) + most > rules.budget_month:
                raise BlockedError("budget", f"The budget of {rules.name} for this month is used.")
            if limit and sum(spent.values(), Decimal(0)) + most > limit:
                raise BlockedError("budget", "The budget for language models is used.")

    def ask(
        self, candidate: _Candidate, system: str, messages: Messages, *, as_json: bool,
        actor: str, purpose: str, shared: Shared, max_tokens: int = 0,
        evidence: Sequence[str] = (), permit: bool = True,
    ) -> Reply:  # fmt: skip
        """One provider, with a record of the request and of the answer."""
        config, used = candidate.config, Outbound()
        messages = [
            {**m, "content": self.clean(m["content"], is_local=config.is_local, used=used)}
            for m in messages
        ]
        started = time.perf_counter()
        reply, outcome, decision = Reply(""), "ok", "connection test without data"
        failure: Failure = ""
        sent = json.dumps({"system": system, "messages": messages}, ensure_ascii=False)
        size = estimate(sent)
        was_sent = False

        def check() -> None:
            nonlocal decision
            if permit:
                decision = self._permit(candidate, purpose, shared)

        try:
            check()
            self._check_provider(candidate, size, max_tokens or config.max_tokens)
            with self._places.take(candidate.key, candidate.rules.concurrency):
                was_sent = True
                answered: Reply = self._client(candidate).complete(
                    system, messages, as_json=as_json, max_tokens=max_tokens, before_retry=check
                )
            reply = answered
            self._health.pop(candidate.key, None)
            # The log keeps the answer as it came, with the stand-ins.
            return replace(answered, text=used.restore(answered.text))
        except AppError as exc:
            outcome, failure = exc.message, getattr(exc, "category", "server")
            if not isinstance(exc, BlockedError):
                wait = float(getattr(exc, "wait", 0))
                is_closed = wait > MAX_WAIT
                self._health[candidate.key] = _Health(
                    time.monotonic() + (min(wait, 3600) if is_closed else PAUSE), exc.message,
                    is_closed,
                )  # fmt: skip
            raise
        finally:
            tokens_in, tokens_out = reply.tokens_in, reply.tokens_out
            known = reply.usage_known if outcome == "ok" else not was_sent
            if was_sent and not known:
                # Not reported, or the answer was lost on the way: then the estimate counts.
                tokens_in = tokens_in or size
                tokens_out = tokens_out or estimate(reply.text)
            price = cost(candidate.rules.price_in, candidate.rules.price_out, tokens_in, tokens_out)
            keep = self.policy().keep_texts
            shown = keep == "always" or (keep == "hosted" and not config.is_local)
            texts = [t.replace("\0", "") for t in (sent, reply.text)]
            if not shown:
                texts = [f"[{len(t):,} characters, SHA-256 {sha256(t.encode()).hexdigest()}]" if t
                         else "" for t in texts]  # fmt: skip
            elif not was_sent:
                texts[0] = "[not sent]"
            self.pg.run(
                "INSERT INTO ai_log (actor, purpose, provider, model, is_local, shared, outcome, "
                "duration_ms, tokens_in, tokens_out, request, response, revision, prompt_version, "
                "decision, failure, cost, usage_known, evidence) VALUES (%s, %s, %s, %s, %s, %s, %s, "
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                [actor or "system", purpose, config.name, config.model, config.is_local, shared,
                 outcome, max(1, round((time.perf_counter() - started) * 1000)) if was_sent else 0,
                 tokens_in, tokens_out, texts[0][:MAX_LOGGED], texts[1][:MAX_LOGGED],
                 reply.revision[:200], sha256(system.encode()).hexdigest()[:12], decision if was_sent
                 else "blocked", failure, price, known, list(evidence)[:100]],
            )  # fmt: skip

    def test(self, provider_id: UUID | None, actor: str) -> dict[str, Any]:
        """A short question without any data, to see whether a provider answers."""
        stored = next((p for p in self.providers() if p.id == provider_id), None)
        if stored is None:
            raise NotFoundError("This provider does not exist.")
        config = self._config(stored) if stored.id else ProviderConfig.from_settings(self.settings)
        candidate = _Candidate(replace(config, retries=0), stored, stored.credential)
        started = time.perf_counter()
        try:
            reply = self.ask(
                candidate, 'Reply with the JSON object {"ready": true} and nothing else.',
                [{"role": "user", "content": "Are you ready?"}], as_json=True, actor=actor,
                purpose="connection test", shared="question", permit=False,
            )  # fmt: skip
        except AppError as exc:
            return {"ok": False, "message": exc.message}
        found = re.search(r'"ready"\s*:\s*true', reply.text)
        return {
            "ok": True, "duration_ms": round((time.perf_counter() - started) * 1000),
            "message": "The model answers, and it follows the requested format." if found
            else "The model answers, but not in the requested format. Answers may be written by "
                 "fixed rules instead.",
            "tokens": reply.tokens_in + reply.tokens_out,
        }  # fmt: skip

    # --- records ---

    def log(
        self, *, page: int = 1, page_size: int = 50, purpose: str = "", actor: str = ""
    ) -> tuple[list[LogEntry], int]:
        where, params = ["true"], dict[str, Any]()
        for name, value in (("purpose", purpose), ("actor", actor)):
            if value:
                where.append(f"{name} = %({name})s")
                params[name] = value
        clause = " AND ".join(where)
        rows = self.pg.all(
            "SELECT id, ts, actor, purpose, provider, model, is_local, shared, outcome, "
            "duration_ms, tokens_in, tokens_out, revision, prompt_version, decision, failure, cost, "
            f"usage_known, evidence FROM ai_log WHERE {clause} "
            "ORDER BY id DESC LIMIT %(limit)s OFFSET %(offset)s",
            {**params, "limit": page_size, "offset": (page - 1) * page_size},
        )
        total = self.pg.one(f"SELECT count(*) AS n FROM ai_log WHERE {clause}", params)
        return [LogEntry(**r) for r in rows], total["n"] if total else 0

    def log_entry(self, entry_id: int) -> LogEntry:
        row = self.pg.one("SELECT * FROM ai_log WHERE id = %s", [entry_id])
        if row is None:
            raise NotFoundError("This record does not exist.")
        return LogEntry(**{k: v for k, v in row.items() if k != "tenant"})

    def usage(self) -> dict[str, Any]:
        rows = self.pg.all(
            "SELECT provider, model, is_local, count(*) AS requests, "
            "count(*) FILTER (WHERE outcome <> 'ok') AS failed, sum(tokens_in) AS tokens_in, "
            "sum(tokens_out) AS tokens_out, sum(cost) AS cost, count(*) FILTER (WHERE NOT usage_known) "
            "AS estimated, count(*) FILTER (WHERE decision = 'blocked') AS blocked, "
            "round(avg(duration_ms) FILTER (WHERE duration_ms > 0))::int AS average_ms "
            "FROM ai_log WHERE ts > now() - interval '30 days' GROUP BY 1, 2, 3 ORDER BY 4 DESC"
        )
        return {"days": 30, "providers": [dict(r) for r in rows]}


def clean_up(pg: Postgres) -> None:
    """Deletes old records and conversations. The detector calls this once an hour."""
    row = pg.one("SELECT settings FROM ai_policy")
    stored = row["settings"] if row else {}
    default = AiPolicyInput()
    pg.run(
        "DELETE FROM ai_log WHERE ts < now() - make_interval(days => %s)",
        [stored.get("keep_log_days", default.keep_log_days)],
    )
    pg.run(
        "DELETE FROM conversations WHERE updated_at < now() - make_interval(days => %s)",
        [stored.get("keep_conversations_days", default.keep_conversations_days)],
    )


class Session:
    """One request of a feature. It behaves like a single provider, and asks the next one when one
    fails. `name` and `model` are those of the model that answered."""

    def __init__(
        self, gateway: AiGateway, actor: str, purpose: str, shared: Shared,
        evidence: Sequence[str] = (),
    ) -> None:  # fmt: skip
        self.evidence = evidence
        self.gateway = gateway
        self.actor = actor
        self.purpose = purpose
        self.shared = shared
        self.failures: list[str] = []
        self.name, self.model = "mock", "built-in rules"
        self.is_local = False
        state = gateway._refresh()
        self.is_external = state.policy.use_models and any(
            c.config.is_local or state.policy.allow_external for c in state.candidates
        )
        self.hide_names = state.policy.hide_names
        self._found = gateway.candidates(shared, purpose)
        if self._found:
            self._use(self._found[0])

    def _use(self, candidate: _Candidate) -> None:
        config = candidate.config
        self.name, self.model, self.is_local = config.name, config.model, config.is_local

    @property
    def shares(self) -> bool:
        """Whether at least one model may see this kind of data."""
        return bool(self._found)

    def complete(
        self, system: str, messages: Messages, *, as_json: bool = False, max_tokens: int = 0
    ) -> str:
        self.gateway._check_limits()
        last: AppError = UpstreamError("No language model may be asked for this.")
        for candidate in self._found:
            try:
                reply = self.gateway.ask(
                    candidate, system, messages, as_json=as_json, actor=self.actor,
                    purpose=self.purpose, shared=self.shared, max_tokens=max_tokens,
                    evidence=self.evidence,
                )  # fmt: skip
            except AppError as exc:
                last = exc
                self.failures.append(f"{candidate.key}: {exc.message}")
                logger.warning("ai_fallback", extra={"provider": candidate.key})
                continue
            self._use(candidate)
            return reply.text
        raise last

    def explain(self, system_prompt: str, payload: str) -> str:
        return self.complete(system_prompt, [{"role": "user", "content": payload}]).strip()

    def generate(self, request: GenerateRequest) -> ModelAnswer:
        """Falls back to the built-in translator, so that questions work without any model."""
        from app.ai.mock_provider import MockProvider

        fixed = MockProvider()
        if self._found:
            try:
                text = self.complete(request.system_prompt, build_messages(request), as_json=True)
                return parse_answer(text)
            except AppError as exc:
                self.failures.append(exc.message)
        self.name, self.model, self.is_external = fixed.name, fixed.model, False
        return fixed.generate(request)


def bind(provider: Any, actor: str, purpose: str, shared: Shared) -> Any:
    """The session of a gateway, or the provider itself when it is a single one."""
    return provider.bound(actor, purpose, shared) if isinstance(provider, AiGateway) else provider


def may_share(provider: LLMProvider, default: bool) -> bool:
    """`default` is the setting of the server, for a provider that is not behind the gateway."""
    if isinstance(provider, Session):
        return provider.shares
    return provider.is_external and default


__all__: Sequence[str] = (
    "NAMES", "AiGateway", "AiPolicy", "AiPolicyInput", "ProviderInfo", "ProviderInput", "Session",
    "Shared", "bind", "may_share",
)  # fmt: skip
