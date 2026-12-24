"""Event schemas: what each event type must contain and how long it is kept."""

import json
import re
import threading
import time
from datetime import UTC, datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.clickhouse import Database
from app.core.errors import ConflictError, NotFoundError

EVENT_NAME = r"^[a-z][a-z0-9_]{0,63}$"
PROPERTY_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_RETENTION_DAYS = 3650

# Columns that a schema may constrain. event_name and timestamp are always required.
RULE_COLUMNS = frozenset({
    "source", "environment", "user_id", "session_id", "account_id", "country", "platform", "plan",
    "product", "endpoint", "status", "status_code", "duration_ms", "revenue", "message",
})  # fmt: skip


class ColumnRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    required: bool = False
    enum: list[str] | None = Field(default=None, max_length=200)
    min: float | None = None
    max: float | None = None


class PropertyRule(ColumnRule):
    type: Literal["string", "integer", "number", "boolean"] = "string"
    max_length: int = Field(default=500, ge=1, le=5000)
    description: str = Field(default="", max_length=300)


class SchemaDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    columns: dict[str, ColumnRule] = Field(default_factory=dict)
    properties: dict[str, PropertyRule] = Field(default_factory=dict, max_length=50)
    allow_unknown_properties: bool = False

    @model_validator(mode="after")
    def _names(self) -> Self:
        if unknown := sorted(set(self.columns) - RULE_COLUMNS):
            raise ValueError(f"Unknown columns: {', '.join(unknown)}")
        if bad := [name for name in self.properties if not PROPERTY_NAME.match(name)]:
            raise ValueError(f"Property names must be lower_snake_case: {', '.join(bad)}")
        return self


class EventSchemaInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: Literal["business", "application"]
    description: str = Field(default="", max_length=500)
    retention_days: int = Field(ge=1, le=MAX_RETENTION_DAYS)
    is_active: bool = True
    definition: SchemaDefinition = Field(default_factory=SchemaDefinition)


class EventSchema(EventSchemaInput):
    event_name: str = Field(pattern=EVENT_NAME)
    schema_version: int = 1
    updated_by: str = "system"
    updated_at: datetime | None = None


def _req(**extra: Any) -> dict[str, Any]:
    return {"required": True, **extra}


def _builtin(
    name: str, category: str, days: int, description: str,
    columns: dict[str, Any] | None = None, properties: dict[str, Any] | None = None,
) -> EventSchema:  # fmt: skip
    return EventSchema.model_validate(
        {
            "event_name": name,
            "category": category,
            "retention_days": days,
            "description": description,
            "definition": {"columns": columns or {}, "properties": properties or {}},
        }
    )


_USER = {"user_id": _req(), "source": _req()}
_ORDER = {**_USER, "account_id": _req(), "product": _req(), "country": _req(), "plan": _req()}

BUILTIN_SCHEMAS: tuple[EventSchema, ...] = (
    _builtin("page_viewed", "business", 180, "A page was opened in the web or mobile app",
             {**_USER, "session_id": _req()}, {"path": _req(), "referrer": {}}),
    _builtin("feature_used", "business", 365, "A user used a product feature",
             _USER, {"feature": _req()}),
    _builtin("signup_completed", "business", 730, "A new user finished signing up",
             {**_USER, "country": _req()}, {"channel": {}}),
    _builtin("subscription_started", "business", 730, "An account started a paid plan",
             {**_USER, "account_id": _req(),
              "plan": _req(enum=["starter", "pro", "enterprise"])},
             {"billing_period": _req(enum=["monthly", "annual"])}),
    _builtin("order_completed", "business", 1095, "A payment succeeded; revenue is in USD",
             {**_ORDER, "revenue": _req(min=0.01, max=1_000_000)},
             {"quantity": {"type": "integer", "min": 1, "max": 100_000}, "coupon": {}}),
    _builtin("order_refunded", "business", 1095, "A payment was returned; revenue is negative",
             {**_ORDER, "revenue": _req(min=-1_000_000, max=-0.01)}, {"reason": {}}),
    _builtin("api_request", "application", 90, "One HTTP request handled by a service",
             {"source": _req(), "endpoint": _req(), "status_code": _req(min=100, max=599),
              "duration_ms": _req(min=0, max=3_600_000)},
             {"method": _req(enum=["GET", "POST", "PUT", "PATCH", "DELETE"])}),
    _builtin("job_completed", "application", 90, "A background job finished or failed",
             {"source": _req(), "duration_ms": _req(min=0)},
             {"job": _req(), "attempt": {"type": "integer", "min": 1, "max": 100}}),
    _builtin("error_logged", "application", 90, "An application error with its message",
             {"source": _req(), "message": _req(), "status": _req(enum=["error"])},
             {"error_type": _req()}),
)  # fmt: skip

_COLUMNS = [
    "event_name", "category", "description", "definition", "retention_days", "schema_version",
    "is_active", "updated_by", "updated_at", "version",
]  # fmt: skip


class SchemaRegistry:
    CACHE_SECONDS = 10.0

    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.event_schemas"
        self._lock = threading.Lock()
        self._cache: dict[str, EventSchema] = {}
        self._loaded_at = 0.0

    def all(self, *, fresh: bool = False) -> dict[str, EventSchema]:
        with self._lock:
            if fresh or not self._cache or time.monotonic() - self._loaded_at > self.CACHE_SECONDS:
                self._cache = self._load()
                self._loaded_at = time.monotonic()
            return dict(self._cache)

    def _load(self) -> dict[str, EventSchema]:
        rows = self.db.query(
            f"SELECT {', '.join(_COLUMNS[:-1])} FROM {self.table} FINAL ORDER BY event_name",
            account="rw",
        ).dicts()
        return {
            r["event_name"]: EventSchema(**{**r, "definition": json.loads(r["definition"])})
            for r in rows
        }

    def get(self, name: str) -> EventSchema:
        schema = self.all(fresh=True).get(name)
        if schema is None:
            raise NotFoundError(f"There is no event schema named {name}.")
        return schema

    def create(self, name: str, data: EventSchemaInput, actor: str) -> EventSchema:
        if name in self.all(fresh=True):
            raise ConflictError(f"An event schema named {name} already exists.")
        return self._save(EventSchema(event_name=name, **data.model_dump()), actor)

    def update(self, name: str, data: EventSchemaInput, actor: str) -> EventSchema:
        current = self.get(name)
        if data.category != current.category:
            raise ConflictError("The category cannot change: stored events are sorted by it.")
        merged = EventSchema(
            event_name=name, schema_version=current.schema_version + 1, **data.model_dump()
        )
        return self._save(merged, actor)

    def _save(self, schema: EventSchema, actor: str) -> EventSchema:
        saved = schema.model_copy(update={"updated_by": actor, "updated_at": datetime.now(UTC)})
        self.db.insert(self.table, [self._row(saved)], _COLUMNS)
        self._loaded_at = 0.0
        return saved

    @staticmethod
    def _row(s: EventSchema) -> list[Any]:
        return [
            s.event_name, s.category, s.description, s.definition.model_dump_json(),
            s.retention_days, s.schema_version, s.is_active, s.updated_by, s.updated_at,
            time.time_ns(),
        ]  # fmt: skip

    def ensure_builtin(self) -> int:
        existing = self.all(fresh=True)
        now = datetime.now(UTC)
        missing = [s for s in BUILTIN_SCHEMAS if s.event_name not in existing]
        if missing:
            rows = [self._row(s.model_copy(update={"updated_at": now})) for s in missing]
            self.db.insert(self.table, rows, _COLUMNS)
            self._loaded_at = 0.0
        return len(missing)

    def apply_retention(self, schema: EventSchema) -> None:
        """Rewrite retention_days on stored events. Runs as a background mutation."""
        self.db.client("rw").command(
            f"ALTER TABLE {self.db.analytics}.events UPDATE retention_days = {{days:UInt16}} "
            "WHERE category = {category:String} AND event_name = {name:String} "
            "AND retention_days != {days:UInt16}",
            parameters={
                "days": schema.retention_days,
                "category": schema.category,
                "name": schema.event_name,
            },
        )
