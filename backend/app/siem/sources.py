"""Log sources, their keys, custom parsers, and what the pipeline loads from them."""

import hashlib
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Self
from uuid import UUID, uuid4, uuid5
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.core.clickhouse import Account, Database
from app.core.config import ServiceSettings
from app.core.errors import AuthenticationError, BadRequestError, ConflictError, NotFoundError
from app.core.tenants import DEFAULT, SLUG, RateLimit, TenantService, scoped
from app.siem.custom import NAME, CustomParser, CustomParserDefinition, check_name
from app.siem.parsers import REGISTRY
from app.siem.pipeline import CHECK_TYPE, UNASSIGNED, Batch, Incoming, Indicator, Pipeline, Source
from app.siem.protect import Protector
from app.siem.routing import RoutingService
from app.siem.schema import COLUMNS

logger = logging.getLogger(__name__)

KEY_PREFIX = "ori_"
OLD_KEY_PREFIX = "vgt_"  # keys from version 0.3 keep working
OLDEST_KEY_PREFIX = "esl_"  # and so do keys from before
SourceState = Literal["active", "silent", "waiting", "off"]


class SourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80,
                               pattern=r"^[\w .:/()-]+$"),
    ]  # fmt: skip
    transport: Literal["syslog", "http"]
    parser: str = Field(default="auto", max_length=60)
    senders: list[str] = Field(default_factory=list, max_length=200)
    timezone: str = Field(default="UTC", max_length=60)
    retention_days: int = Field(default=90, ge=1, le=3650)
    # An alert is raised when nothing arrives for this long. 0 turns that off.
    silent_minutes: int = Field(default=0, ge=0, le=43_200)
    is_enabled: bool = True
    # The entry of the integration catalog that this source belongs to.
    integration: str = Field(default="", max_length=80, pattern=r"^[a-z0-9-]*$")
    # For webhooks: the header with the HMAC-SHA256 of the body, and the credential with its secret.
    signature_header: str = Field(default="", max_length=60, pattern=r"^[A-Za-z0-9-]*$")
    signature_secret: str = Field(default="", max_length=100, pattern=r"^[A-Za-z0-9_.-]*$")

    @field_validator("senders")
    @classmethod
    def _networks(cls, values: list[str]) -> list[str]:
        try:
            return [str(ipaddress.ip_network(v.strip(), strict=False)) for v in values if v.strip()]
        except ValueError as exc:
            raise ValueError(f"not an address or network: {exc}") from exc

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("use a time zone name such as UTC or Asia/Dhaka") from exc
        return value

    @model_validator(mode="after")
    def _transport(self) -> Self:
        if self.transport == "syslog" and not self.senders:
            raise ValueError("a syslog source needs the addresses that send to it")
        if self.name == UNASSIGNED:
            raise ValueError("this name is reserved")
        if bool(self.signature_header) != bool(self.signature_secret):
            raise ValueError("a signature needs both the header and the credential")
        return self


class LogSource(SourceInput):
    id: UUID
    key_hint: str = ""
    updated_by: str
    updated_at: datetime
    state: SourceState = "waiting"
    last_received: datetime | None = None
    events_24h: int = 0
    unparsed_24h: int = 0
    megabytes_24h: float = 0


class NewLogSource(BaseModel):
    source: LogSource
    key: str = ""  # shown once


class UnassignedSender(BaseModel):
    sender: str
    source_type: str
    events: int
    last_received: datetime
    sample: str


class CustomParserInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(default="", max_length=300)
    definition: CustomParserDefinition


class CustomParserRecord(CustomParserInput):
    name: str = Field(pattern=NAME)
    updated_by: str = ""
    updated_at: datetime | None = None


_COLUMNS = ["id", "name", "parser", "transport", "senders", "timezone", "retention_days",
            "silent_minutes", "key_hash", "key_hint", "is_enabled", "is_deleted", "updated_by",
            "updated_at", "version", "integration", "signature"]  # fmt: skip
_PARSER_COLUMNS = ["name", "description", "definition", "is_deleted", "updated_by", "updated_at",
                   "version"]  # fmt: skip


def new_key(tenant: str) -> str:
    """The tenant is part of the key, so the intake knows where to look it up."""
    return f"{KEY_PREFIX}{tenant}.{secrets.token_hex(20)}"


def tenant_of_key(key: str) -> str | None:
    if key.startswith(OLDEST_KEY_PREFIX):
        return DEFAULT
    if not key.startswith((KEY_PREFIX, OLD_KEY_PREFIX)):
        return None
    slug = key.partition("_")[2].partition(".")[0]
    return slug if re.match(SLUG, slug) else None


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class SourceService:
    def __init__(self, db: Database, tenant: str = DEFAULT) -> None:
        self.db = db
        self.tenant = tenant
        self.table = f"{db.app}.log_sources"
        self.parser_table = f"{db.app}.custom_parsers"
        self._lock = threading.Lock()

    # --- sources ---

    def _rows(self) -> list[dict[str, Any]]:
        fields = ", ".join(c for c in _COLUMNS if c not in ("is_deleted", "version"))
        rows = self.db.query(
            f"SELECT {fields} FROM {self.table} FINAL WHERE is_deleted = false ORDER BY name",
            account="rw",
        ).dicts()
        for row in rows:
            header, _, secret = row.pop("signature").partition(" ")
            row.update(signature_header=header, signature_secret=secret)
        return rows

    def all(self) -> list[LogSource]:
        activity = {
            row["source_name"]: row
            for row in self.db.query(
                "SELECT source_name, max(a.last_received) AS last, "
                "sumIf(a.events, a.hour > now() - INTERVAL 24 HOUR) AS events, "
                "sumIf(a.unparsed, a.hour > now() - INTERVAL 24 HOUR) AS unparsed, "
                "sumIf(a.bytes, a.hour > now() - INTERVAL 24 HOUR) AS bytes "
                f"FROM {self.db.analytics}.source_activity AS a GROUP BY source_name"
            ).dicts()
        }
        now = datetime.now(UTC)
        result = []
        for row in self._rows():
            row.pop("key_hash")
            source = LogSource(**row)
            if seen := activity.get(source.name):
                source.last_received = seen["last"]
                source.events_24h, source.unparsed_24h = int(seen["events"]), int(seen["unparsed"])
                source.megabytes_24h = round(int(seen["bytes"]) / 1e6, 2)
            limit = (source.silent_minutes or 24 * 60) * 60
            if not source.is_enabled:
                source.state = "off"
            elif source.last_received is None:
                source.state = "waiting"
            else:
                quiet = (now - source.last_received).total_seconds() > limit
                source.state = "silent" if quiet else "active"
            result.append(source)
        return result

    def get(self, source_id: UUID) -> LogSource:
        for source in self.all():
            if source.id == source_id:
                return source
        raise NotFoundError("This log source does not exist.")

    def _check(self, data: SourceInput, source_id: UUID | None) -> None:
        if data.parser != "auto" and data.parser not in REGISTRY:
            known = {p.name for p in self.custom_parsers()}
            if data.parser not in known:
                raise BadRequestError(f"There is no parser named {data.parser}.")
        for row in self._rows():
            if row["name"].lower() == data.name.lower() and row["id"] != source_id:
                raise ConflictError("A log source with this name already exists.")

    def create(self, data: SourceInput, actor: str) -> NewLogSource:
        key = new_key(self.tenant) if data.transport == "http" else ""
        with self._lock:
            self._check(data, None)
            source_id = uuid4()
            self._write(source_id, data, actor, hash_key(key) if key else "", key[-4:])
        return NewLogSource(source=self.get(source_id), key=key)

    def update(self, source_id: UUID, data: SourceInput, actor: str) -> LogSource:
        with self._lock:
            row = self._row(source_id)
            if row["transport"] != data.transport:
                raise ConflictError("The transport cannot change. Create a new source instead.")
            self._check(data, source_id)
            self._write(source_id, data, actor, row["key_hash"], row["key_hint"])
        return self.get(source_id)

    def rotate_key(self, source_id: UUID, actor: str) -> NewLogSource:
        with self._lock:
            row = self._row(source_id)
            if row["transport"] != "http":
                raise BadRequestError("Only HTTP sources have a key.")
            key = new_key(self.tenant)
            data = SourceInput(**{k: row[k] for k in SourceInput.model_fields})
            self._write(source_id, data, actor, hash_key(key), key[-4:])
        return NewLogSource(source=self.get(source_id), key=key)

    def delete(self, source_id: UUID, actor: str) -> str:
        with self._lock:
            row = self._row(source_id)
            data = SourceInput(**{k: row[k] for k in SourceInput.model_fields})
            self._write(source_id, data, actor, "", "", deleted=True)
        return data.name

    def _row(self, source_id: UUID) -> dict[str, Any]:
        for row in self._rows():
            if row["id"] == source_id:
                return row
        raise NotFoundError("This log source does not exist.")

    def _write(
        self, source_id: UUID, d: SourceInput, actor: str, key_hash: str, hint: str,
        *, deleted: bool = False,
    ) -> None:  # fmt: skip
        row = [source_id, d.name, d.parser, d.transport, d.senders, d.timezone, d.retention_days,
               d.silent_minutes, key_hash, hint, d.is_enabled, deleted, actor, datetime.now(UTC),
               time.time_ns(), d.integration,
               f"{d.signature_header} {d.signature_secret}".strip()]  # fmt: skip
        self.db.insert(self.table, [row], _COLUMNS)

    def apply_retention(self, source: LogSource) -> None:
        """Rewrite retention_days on stored events. Runs as a background mutation."""
        self.db.client("rw").command(
            f"ALTER TABLE {self.db.analytics}.security_events UPDATE retention_days = "
            "{days:UInt16} WHERE source_name = {name:String} AND retention_days != {days:UInt16}",
            parameters={"days": source.retention_days, "name": source.name},
        )

    def unassigned(self) -> list[UnassignedSender]:
        """Senders without a source, so that an administrator can add one."""
        rows = self.db.query(
            "SELECT host_ip AS sender, topK(1)(source_type)[1] AS source_type, count() AS events, "
            "max(received_at) AS last_received, substring(any(raw), 1, 300) AS sample "
            f"FROM {self.db.analytics}.security_events AS e "
            "WHERE e.source_name = {u:String} "
            "AND received_at > now() - INTERVAL 24 HOUR AND host_ip != '' "
            f"AND e.source_type != '{CHECK_TYPE}' "
            "GROUP BY sender ORDER BY events DESC LIMIT 100",
            {"u": UNASSIGNED},
        ).dicts()
        return [UnassignedSender(**row) for row in rows]

    # --- custom parsers ---

    def custom_parsers(self) -> list[CustomParserRecord]:
        rows = self.db.query(
            f"SELECT name, description, definition, updated_by, updated_at "
            f"FROM {self.parser_table} FINAL WHERE is_deleted = false ORDER BY name",
            account="rw",
        ).dicts()
        return [
            CustomParserRecord(**{**r, "definition": json.loads(r["definition"])}) for r in rows
        ]

    def save_parser(
        self, name: str, data: CustomParserInput, actor: str, *, create: bool
    ) -> CustomParserRecord:
        try:
            check_name(name)
        except ValueError as exc:
            raise ConflictError(str(exc)) from exc
        exists = any(p.name == name for p in self.custom_parsers())
        if create and exists:
            raise ConflictError(f"A parser named {name} already exists.")
        if not create and not exists:
            raise NotFoundError(f"There is no parser named {name}.")
        self._write_parser(name, data, actor)
        return CustomParserRecord(name=name, updated_by=actor, updated_at=datetime.now(UTC),
                                  **data.model_dump())  # fmt: skip

    def delete_parser(self, name: str, actor: str) -> None:
        found = next((p for p in self.custom_parsers() if p.name == name), None)
        if found is None:
            raise NotFoundError(f"There is no parser named {name}.")
        if used := [s["name"] for s in self._rows() if s["parser"] == name]:
            raise ConflictError(f"This parser is used by {', '.join(used)}.")
        self._write_parser(name, found, actor, deleted=True)

    def _write_parser(
        self, name: str, data: CustomParserInput, actor: str, *, deleted: bool = False
    ) -> None:
        row = [name, data.description, data.definition.model_dump_json(), deleted, actor,
               datetime.now(UTC), time.time_ns()]  # fmt: skip
        self.db.insert(self.parser_table, [row], _PARSER_COLUMNS)


class PipelineRuntime:
    """A pipeline that follows changes to sources, parsers and indicators."""

    CONFIG_SECONDS = 15.0
    INDICATOR_SECONDS = 60.0

    def __init__(
        self, db: Database, collector: str, *, account: Account = "ingest", retention_days: int = 90
    ) -> None:
        self.db = db
        self.account = account
        settings = db.settings
        self.pipeline = Pipeline(collector, retention_days, Protector(
            getattr(settings, "data_token_key", None), db.app,
            cards_everywhere=getattr(settings, "mask_card_numbers", False),
        ))  # fmt: skip
        self.keys: dict[str, Source] = {}
        self._lock = threading.Lock()
        self._config_at = self._indicators_at = 0.0
        self._indicator_version = -1

    def refresh(self, *, force: bool = False) -> None:
        """Raises when ClickHouse is unreachable. The last configuration stays in place then."""
        with self._lock:
            now = time.monotonic()
            if force or now - self._config_at > self.CONFIG_SECONDS or not self._config_at:
                self._load_config()
                self._config_at = now
            if (
                force
                or now - self._indicators_at > self.INDICATOR_SECONDS
                or not self._indicators_at
            ):
                self._load_indicators()
                self._indicators_at = now

    def changed(self) -> None:
        """The next request loads the sources and parsers again."""
        with self._lock:
            self._config_at = 0.0

    def _reload_soon(self) -> None:
        """Load the sources again, but not for every request with a wrong key."""
        with self._lock:
            if time.monotonic() - self._config_at > 2:
                self._load_config()
                self._config_at = time.monotonic()

    def _load_config(self) -> None:
        rows = self.db.query(
            "SELECT name, parser, transport, senders, timezone, retention_days, key_hash, "
            f"signature FROM {self.db.app}.log_sources FINAL "
            "WHERE is_deleted = false AND is_enabled = true",
            account=self.account,
        ).dicts()
        syslog, keys = [], {}
        for row in rows:
            source = Source(
                row["name"], row["parser"], row["timezone"], row["retention_days"],
                tuple(ipaddress.ip_network(n) for n in row["senders"]), row["signature"],
            )  # fmt: skip
            if row["transport"] == "http":
                keys[row["key_hash"]] = source
            else:
                syslog.append(source)
        parsers = {}
        for name, definition in self.db.query(
            f"SELECT name, definition FROM {self.db.app}.custom_parsers FINAL "
            "WHERE is_deleted = false ORDER BY name",
            account=self.account,
        ).rows:
            try:
                parsers[name] = CustomParser(
                    name, CustomParserDefinition.model_validate_json(definition)
                )
            except ValueError as exc:
                logger.error(
                    "custom_parser_invalid", extra={"parser": name, "error": str(exc)[:300]}
                )
        self.pipeline.router.load(RoutingService(self.db).all(self.account))  # type: ignore[arg-type]
        self.pipeline.custom = parsers
        self.pipeline.set_sources(syslog)
        self.keys = keys

    def _load_indicators(self) -> None:
        table = f"{self.db.app}.indicators"
        version = self.db.query(f"SELECT max(version) FROM {table}", account=self.account).rows[0][
            0
        ]
        if version == self._indicator_version and int(time.time()) % 3600 > 60:
            return  # nothing new; once an hour reload anyway, because indicators expire
        rows = self.db.query(
            f"SELECT type, value, argMax(source, score), max(score) AS best FROM {table} FINAL "
            "WHERE is_deleted = false AND (valid_until IS NULL OR valid_until > now()) "
            "GROUP BY type, value LIMIT 2000000",
            account=self.account,
        ).rows
        self.pipeline.indicators = {
            (kind, value): Indicator(value, source, int(score))
            for kind, value, source, score in rows
        }
        self._indicator_version = version

    def source_for_key(self, key: str) -> Source:
        self.refresh()
        if tenant_of_key(key) is None:
            source = None
        elif (source := self.keys.get(hash_key(key))) is None:
            self._reload_soon()  # the key can be new
            source = self.keys.get(hash_key(key))
        if source is None:
            raise AuthenticationError("The source key is missing, wrong or turned off.")
        return source

    def store(self, items: Sequence[Incoming], batch_id: UUID) -> Batch:
        """Parse, route and store. The same batch id again changes nothing."""
        batch = self.pipeline.process(items, batch_id)
        if batch.rows:
            self.db.insert(
                f"{self.db.analytics}.security_events", batch.rows, COLUMNS,
                dedup_token=str(batch_id), account=self.account,
            )  # fmt: skip
        return batch


class TenantRuntimes:
    """One pipeline per tenant, for the collector. The most specific sender network wins."""

    def __init__(self, control: Database, settings: ServiceSettings, collector: str) -> None:
        self.settings = settings
        self.collector = collector
        self.registry = TenantService(control, account="ingest")
        self.limits: dict[str, RateLimit] = {DEFAULT: RateLimit(0)}
        self.runtimes = {
            DEFAULT: PipelineRuntime(
                control, collector, retention_days=settings.siem_retention_days
            )
        }
        self._routes: dict[str, str] = {}

    def refresh(self) -> None:
        active = {t.slug: t for t in self.registry.active()}
        for slug in active.keys() - self.runtimes.keys():
            self.runtimes[slug] = PipelineRuntime(
                Database(scoped(self.settings, slug)), self.collector,
                retention_days=self.settings.siem_retention_days,
            )  # fmt: skip
        for slug in self.runtimes.keys() - active.keys():
            self.runtimes.pop(slug).db.close()
        for slug, runtime in list(self.runtimes.items()):
            runtime.refresh()
            self.limits.setdefault(slug, RateLimit(0)).set(active[slug].eps_limit)
        self._routes = {}

    def tenant_of(self, sender: str) -> str:
        """The tenant with a log source for this sender, or the first tenant."""
        if sender not in self._routes:
            best = (-1, DEFAULT)
            for slug, runtime in list(self.runtimes.items()):
                found = runtime.pipeline.best_match(sender)
                if found and found[0] > best[0]:
                    best = (found[0], slug)
            if len(self._routes) > 10_000:
                self._routes = {}
            self._routes[sender] = best[1]
        return self._routes[sender]

    def is_known(self, sender: str) -> bool:
        return any(r.pipeline.best_match(sender) for r in list(self.runtimes.values()))

    def store(self, items: Sequence[Incoming], batch_id: UUID) -> list[Batch]:
        groups: dict[str, list[Incoming]] = {}
        for item in items:
            groups.setdefault(self.tenant_of(item.sender), []).append(item)
        # A batch that fails in the middle comes again with the same ids, so nothing doubles.
        return [
            self.runtimes[slug].store(group, uuid5(batch_id, slug))
            for slug, group in groups.items()
        ]

    def close(self) -> None:
        for runtime in self.runtimes.values():
            runtime.db.close()
