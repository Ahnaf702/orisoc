"""Turn untrusted input rows into typed ClickHouse rows, or into readable errors."""

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Annotated, Any, Literal
from uuid import UUID, uuid5

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, ValidationError

from app.services.event_schemas import ColumnRule, EventSchema, PropertyRule

MAX_CLOCK_SKEW = timedelta(minutes=10)
MAX_PROPERTIES = 50

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


class RecordError(Exception):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


def _iso_only(value: Any) -> Any:
    # Bare numbers are ambiguous (seconds or milliseconds), so they are refused.
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", value):
        raise ValueError("must be an ISO 8601 date and time, for example 2026-01-31T09:30:00Z")
    return value


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _clean(value: str) -> str:
    if _CONTROL.search(value):
        raise ValueError("contains control characters")
    return value


Text = Annotated[str, Field(max_length=200), AfterValidator(_clean)]


class EventInput(BaseModel):
    """The public shape of one event. Unknown fields are refused, never dropped silently."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, coerce_numbers_to_str=True)

    event_name: str = Field(max_length=64)
    timestamp: Annotated[datetime, BeforeValidator(_iso_only), AfterValidator(_utc)]
    event_id: UUID | None = None
    source: Text = ""
    environment: Text = "production"
    user_id: Text = ""
    session_id: Text = ""
    account_id: Text = ""
    country: Annotated[str, Field(pattern=r"^([A-Z]{2})?$")] = ""
    platform: Text = ""
    plan: Text = ""
    product: Text = ""
    endpoint: Text = ""
    status: Literal["ok", "error"] = "ok"
    status_code: int = Field(default=0, ge=0, le=599)
    duration_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    revenue: Decimal = Field(default=Decimal(0), max_digits=18, decimal_places=2)
    message: Annotated[str, Field(max_length=4000), AfterValidator(_clean)] = ""
    properties: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


EVENT_COLUMNS = [
    "event_id", "timestamp", "category", "event_name", "source", "environment", "user_id",
    "session_id", "account_id", "country", "platform", "plan", "product", "endpoint", "status",
    "status_code", "duration_ms", "revenue", "message", "properties", "batch_id",
    "schema_version", "retention_days",
]  # fmt: skip


def _bounds(name: str, value: float, rule: ColumnRule) -> list[str]:
    if rule.min is not None and value < rule.min:
        return [f"{name}: must be at least {rule.min:g}"]
    if rule.max is not None and value > rule.max:
        return [f"{name}: must be at most {rule.max:g}"]
    return []


def _check_columns(event: EventInput, schema: EventSchema) -> list[str]:
    errors: list[str] = []
    for name, rule in schema.definition.columns.items():
        value = getattr(event, name)
        present = name in event.model_fields_set and value not in ("", None)
        if not present:
            if rule.required:
                errors.append(f"{name}: is required for {schema.event_name}")
            continue
        if rule.enum is not None and str(value) not in rule.enum:
            errors.append(f"{name}: must be one of {', '.join(rule.enum)}")
        if isinstance(value, int | float | Decimal):
            errors.extend(_bounds(name, float(value), rule))
    return errors


def _property(name: str, value: Any, rule: PropertyRule) -> tuple[str, list[str]]:
    label = f"properties.{name}"
    text = ("true" if value else "false") if isinstance(value, bool) else str(value)
    number: float | None = None
    if rule.type == "boolean":
        if text.lower() not in ("true", "false"):
            return text, [f"{label}: must be true or false"]
        text = text.lower()
    elif rule.type in ("integer", "number"):
        try:
            number = int(text) if rule.type == "integer" else float(text)
        except ValueError:
            kind = "a whole number" if rule.type == "integer" else "a number"
            return text, [f"{label}: must be {kind}"]
        if number != number or number in (float("inf"), float("-inf")):
            return text, [f"{label}: must be a number"]
    elif len(text) > rule.max_length:
        return text, [f"{label}: is longer than {rule.max_length} characters"]
    errors = _bounds(label, number, rule) if number is not None else []
    if rule.enum is not None and text not in rule.enum:
        errors.append(f"{label}: must be one of {', '.join(rule.enum)}")
    return text, errors


def _check_properties(event: EventInput, schema: EventSchema) -> tuple[dict[str, str], list[str]]:
    rules = schema.definition.properties
    given = {k: v for k, v in event.properties.items() if v is not None and v != ""}
    errors = [
        f"properties.{name}: is required for {schema.event_name}"
        for name, rule in rules.items()
        if rule.required and name not in given
    ]
    if len(given) > MAX_PROPERTIES:
        return {}, [*errors, f"properties: has more than {MAX_PROPERTIES} entries"]
    clean: dict[str, str] = {}
    for name, value in given.items():
        rule = rules.get(name)
        if rule is None:
            if not schema.definition.allow_unknown_properties:
                errors.append(f"properties.{name[:64]}: is not defined for {schema.event_name}")
                continue
            rule = PropertyRule()
        clean[name], found = _property(name, value, rule)
        errors.extend(found)
    return clean, errors


def _message(error: Any) -> str:
    where = ".".join(str(part) for part in error["loc"][:2]) or "record"
    if error["type"] == "extra_forbidden":
        return f"{where}: is not a known field"
    if error["type"] == "missing":
        return f"{where}: is required"
    if where == "country":
        return "country: must be a two-letter upper-case code, for example US"
    text = str(error["msg"]).removeprefix("Value error, ")
    return f"{where}: {text[:1].lower()}{text[1:]}"


def build_row(
    record: Mapping[str, Any],
    *,
    row_number: int,
    schemas: Mapping[str, EventSchema],
    batch_id: UUID,
    now: datetime,
) -> list[Any]:
    """Validate one record. Raises RecordError with every problem found."""
    try:
        event = EventInput.model_validate(record)
    except ValidationError as exc:
        messages = [_message(e) for e in exc.errors(include_url=False, include_input=False)]
        raise RecordError(list(dict.fromkeys(messages))) from exc

    schema = schemas.get(event.event_name)
    if schema is None:
        raise RecordError([f"event_name: there is no schema named {event.event_name}"])
    if not schema.is_active:
        raise RecordError([f"event_name: the schema {event.event_name} is turned off"])

    errors = _check_columns(event, schema)
    properties, property_errors = _check_properties(event, schema)
    errors.extend(property_errors)
    if event.timestamp > now + MAX_CLOCK_SKEW:
        errors.append("timestamp: is in the future")
    elif event.timestamp < now - timedelta(days=schema.retention_days):
        errors.append(f"timestamp: is older than the {schema.retention_days}-day retention period")
    if errors:
        raise RecordError(errors)

    # Without an id from the sender, derive one from the batch, so a retry matches.
    event_id = event.event_id or uuid5(batch_id, str(row_number))
    return [
        event_id, event.timestamp, schema.category, event.event_name, event.source,
        event.environment, event.user_id, event.session_id, event.account_id, event.country,
        event.platform, event.plan, event.product, event.endpoint, event.status,
        event.status_code, event.duration_ms, event.revenue, event.message, properties, batch_id,
        schema.schema_version, schema.retention_days,
    ]  # fmt: skip
