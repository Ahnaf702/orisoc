from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

import pytest

from app.services.event_schemas import BUILTIN_SCHEMAS, SchemaDefinition
from app.services.records import EVENT_COLUMNS, RecordError, build_row

NOW = datetime(2026, 6, 15, 12, tzinfo=UTC)
BATCH = UUID("00000000-0000-0000-0000-000000000001")
SCHEMAS = {s.event_name: s for s in BUILTIN_SCHEMAS}
ORDER = {
    "event_name": "order_completed", "timestamp": "2026-06-15T10:00:00Z", "source": "checkout",
    "user_id": "u1", "account_id": "a1", "product": "Insights", "country": "US", "plan": "pro",
    "revenue": "49.00", "properties": {"quantity": 1},
}  # fmt: skip


def build(**changes: Any) -> dict[str, Any]:
    record = {k: v for k, v in {**ORDER, **changes}.items() if v is not ...}
    row = build_row(record, row_number=1, schemas=SCHEMAS, batch_id=BATCH, now=NOW)
    return dict(zip(EVENT_COLUMNS, row, strict=True))


def errors(**changes: Any) -> list[str]:
    with pytest.raises(RecordError) as caught:
        build(**changes)
    return caught.value.errors


def test_builds_a_typed_row() -> None:
    row = build()
    assert row["category"] == "business"
    assert row["revenue"] == Decimal("49.00")
    assert row["properties"] == {"quantity": "1"}
    assert row["retention_days"] == 1095
    assert row["timestamp"] == datetime(2026, 6, 15, 10, tzinfo=UTC)


def test_event_id_is_stable_for_the_same_batch_and_row() -> None:
    assert build()["event_id"] == build()["event_id"]
    given = "11111111-1111-1111-1111-111111111111"
    assert build(event_id=given)["event_id"] == UUID(given)


def test_converts_time_zones_to_utc() -> None:
    assert build(timestamp="2026-06-15T12:00:00+06:00")["timestamp"].hour == 6
    assert build(timestamp="2026-06-15 10:00:00")["timestamp"].hour == 10


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"event_name": "nope"}, "there is no schema named nope"),
        ({"event_name": ...}, "event_name: is required"),
        ({"timestamp": "yesterday"}, "timestamp: must be an ISO 8601"),
        ({"timestamp": 1750000000}, "timestamp: must be an ISO 8601"),
        ({"timestamp": "2026-13-45T10:00:00Z"}, "timestamp:"),
        ({"timestamp": "2026-06-16T10:00:00Z"}, "in the future"),
        ({"timestamp": "2020-01-01T00:00:00Z"}, "older than the 1095-day retention"),
        ({"country": "usa"}, "country: must be a two-letter"),
        ({"revenue": "-5"}, "revenue: must be at least 0.01"),
        ({"revenue": "1.234"}, "revenue:"),
        ({"revenue": "NaN"}, "revenue:"),
        ({"revenue": ...}, "revenue: is required for order_completed"),
        ({"account_id": ""}, "account_id: is required for order_completed"),
        ({"surprise": 1}, "surprise: is not a known field"),
        ({"properties": {"quantity": "many"}}, "properties.quantity: must be a whole number"),
        ({"properties": {"quantity": 0}}, "properties.quantity: must be at least 1"),
        ({"properties": {"other": "x"}}, "properties.other: is not defined"),
        ({"properties": "text"}, "properties:"),
        ({"source": "a\x00b"}, "control characters"),
        ({"source": "x" * 201}, "source:"),
        ({"status": "maybe"}, "status:"),
    ],
)
def test_reports_readable_errors(changes: dict[str, Any], expected: str) -> None:
    assert expected in " | ".join(errors(**changes))


def test_reports_every_problem_at_once() -> None:
    assert len(errors(account_id="", product="", revenue="-1")) == 3


def test_inactive_schema() -> None:
    schemas = {
        "order_completed": SCHEMAS["order_completed"].model_copy(update={"is_active": False})
    }
    with pytest.raises(RecordError, match="turned off"):
        build_row(ORDER, row_number=1, schemas=schemas, batch_id=BATCH, now=NOW)


def test_schema_definition_checks_names() -> None:
    with pytest.raises(ValueError, match="Unknown columns"):
        SchemaDefinition.model_validate({"columns": {"nope": {}}})
    with pytest.raises(ValueError, match="lower_snake_case"):
        SchemaDefinition.model_validate({"properties": {"Bad Name": {}}})
