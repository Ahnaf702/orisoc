import json
from datetime import UTC, datetime

import pytest

from app.core.errors import BadRequestError
from app.services.csv_export import csv_lines, safe_cell
from app.services.event_schemas import BUILTIN_SCHEMAS
from app.services.ingestion import detect_format, parse_file
from app.services.records import build_row
from app.services.sample_data import DATASETS, Generator


def test_csv_properties_and_empty_cells() -> None:
    text = (
        'event_name,timestamp,country,properties,properties.path\n'
        'page_viewed,2026-01-01T00:00:00Z,,"{""a"": 1}",/home\n'
    )  # fmt: skip
    (row,) = parse_file(text.encode(), "csv")
    assert row.number == 2
    assert row.record == {
        "event_name": "page_viewed", "timestamp": "2026-01-01T00:00:00Z",
        "properties": {"a": 1, "path": "/home"},
    }  # fmt: skip


def test_csv_keeps_going_after_bad_rows() -> None:
    text = "event_name,timestamp,properties\na,b\nx,y,{bad\nok,t,\nx,y,z,extra\n"
    rows = list(parse_file(text.encode("utf-8-sig"), "csv"))
    assert [bool(r.error) for r in rows] == [True, True, False, True]


@pytest.mark.parametrize(
    ("content", "file_format", "message"),
    [
        (b"a,b\n1,2\n", "csv", "missing: event_name, timestamp"),
        (b"event_name,timestamp,timestamp\n", "csv", "duplicate"),
        (b"\xff\xfe\x00", "csv", "UTF-8"),
        (b"  ", "json", "empty"),
        (b"{", "json", "not valid JSON"),
        (b'{"a": 1}', "json", "Expected a JSON array"),
        (b'[{"x": NaN}]', "json", "not valid JSON"),
    ],
)
def test_file_level_errors(content: bytes, file_format: str, message: str) -> None:
    with pytest.raises(BadRequestError, match=message):
        list(parse_file(content, file_format))  # type: ignore[arg-type]


def test_deeply_nested_json_is_refused() -> None:
    with pytest.raises(BadRequestError):
        list(parse_file(b"[" * 200_000, "json"))


def test_json_shapes() -> None:
    assert len(list(parse_file(b'[{"a": 1}, 5]', "json"))) == 2
    assert next(iter(parse_file(b'{"events": [{"a": 1}]}', "json"))).record == {"a": 1}
    rows = list(parse_file(b'{"a": 1}\n\nnot json\n[1]\n', "ndjson"))
    assert [(r.number, bool(r.error)) for r in rows] == [(1, False), (3, True), (4, True)]


def test_detect_format() -> None:
    assert detect_format("A.CSV") == "csv"
    assert detect_format("a.jsonl") == "ndjson"
    with pytest.raises(BadRequestError):
        detect_format("a.xlsx")


def test_csv_export_disarms_formulas() -> None:
    assert safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert safe_cell("@x") == "'@x"
    assert safe_cell(-5) == -5
    assert "".join(csv_lines(["a"], [["x,y"], [None]])) == 'a\r\n"x,y"\r\n""\r\n'


def test_sample_data_is_repeatable_and_valid() -> None:
    now = datetime(2026, 6, 15, 12, tzinfo=UTC)
    dataset = DATASETS["incident-drill"]
    first = list(Generator(dataset, now).events())
    assert json.dumps(first) == json.dumps(list(Generator(dataset, now).events()))
    assert 6000 < len(first) < 10_000
    schemas = {s.event_name: s for s in BUILTIN_SCHEMAS}
    for i, event in enumerate(first):
        build_row(event, row_number=i, schemas=schemas, batch_id=now_id(), now=now)


def now_id():  # type: ignore[no-untyped-def]
    from uuid import UUID

    return UUID(int=1)
