"""Parsers that an administrator defines in the web interface, without writing code.

Patterns run on RE2, which has no backtracking: a badly written pattern can be slow to match
nothing, but it cannot hang a collector.
"""

import csv
import io
import json
from datetime import datetime
from typing import Any, Literal, Self

import re2
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from app.siem.parsers.base import (
    REGISTRY,
    Envelope,
    Parsed,
    Record,
    base,
    flatten,
    key_values,
    parse_time,
    pick,
)
from app.siem.schema import ACTIONS, CATEGORIES, FIELDS, OUTCOMES
from app.siem.xml_records import load_xml

NAME = r"^[a-z][a-z0-9_]{1,48}$"
_FIXED = {"source_type", "source_name", "collector", "parse_status", "threat_indicator",
          "threat_source", "threat_score"}  # fmt: skip
TARGETS = [name for name in FIELDS if name not in _FIXED]
_WORDS: dict[str, tuple[str, ...]] = {
    "category": CATEGORIES, "action": ACTIONS, "outcome": OUTCOMES,
}  # fmt: skip


class CustomParserDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: Literal["regex", "key_value", "json", "csv"]
    match: str = Field(default="", max_length=500)
    pattern: str = Field(default="", max_length=4000)
    fields: dict[str, str] = Field(default_factory=dict, max_length=60)
    constants: dict[str, str] = Field(default_factory=dict, max_length=30)
    value_map: dict[str, dict[str, str]] = Field(default_factory=dict, max_length=20)
    timestamp_field: str = Field(default="", max_length=100)
    timestamp_format: str = Field(default="", max_length=100)

    _match: Any = PrivateAttr(default=None)
    _pattern: Any = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _compile(self) -> Self:
        for name in ("match", "pattern"):
            if text := getattr(self, name):
                try:
                    setattr(self, f"_{name}", re2.compile(text))
                except re2.error as exc:
                    raise ValueError(f"{name}: is not a valid RE2 expression: {exc}") from exc
        if self.format == "regex" and not (self._pattern and self._pattern.groupindex):
            raise ValueError("pattern: needs at least one named group, such as (?P<src_ip>\\S+)")
        if self.format == "csv" and len(self.columns) < 2:
            raise ValueError("pattern: name the columns in their order, for example time;user;ip")
        for part in ("fields", "constants", "value_map"):
            if unknown := sorted(set(getattr(self, part)) - set(TARGETS)):
                raise ValueError(f"{part}: unknown field {', '.join(unknown)}")
        for name, words in _WORDS.items():
            given = {self.constants[name]} if name in self.constants else set()
            given |= set(self.value_map.get(name, {}).values())
            if wrong := sorted(given - set(words)):
                raise ValueError(f"{name}: {', '.join(wrong)} is not one of {', '.join(words)}")
        return self

    @property
    def columns(self) -> list[str]:
        """For CSV, the pattern holds the names of the columns, with the separator between them."""
        return [c.strip() for c in self.pattern.split(self.separator)]

    @property
    def separator(self) -> str:
        return next((s for s in ("\t", ";", "|") if s in self.pattern), ",")


class CustomParser:
    vendor = product = ""

    def __init__(self, name: str, definition: CustomParserDefinition) -> None:
        self.name = name
        self.definition = definition

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        """Automatic detection needs a match expression. A source can also name the parser."""
        expression = self.definition._match
        return expression is not None and bool(expression.search(message))

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        d = self.definition
        values: Record
        if d.format == "regex":
            found = d._pattern.search(message)
            if not found:
                return None
            values = {k: v for k, v in found.groupdict().items() if v is not None}
        elif d.format == "key_value":
            values = key_values(message)
        elif d.format == "csv":
            row = next(csv.reader(io.StringIO(message), delimiter=d.separator), [])
            if len(row) < 2 or row == d.columns:  # a header line is not an event
                return None
            values = {k: v for k, v in zip(d.columns, row, strict=False) if k and v}
        else:
            if record is None:
                try:
                    record = load_xml(message) or json.loads(message)
                except ValueError:
                    return None
            if not isinstance(record, dict):
                return None
            values = record
        if not values:
            return None

        event = base(env, self, message[:4000])  # type: ignore[arg-type]
        event["severity"] = ""
        used = set(d.fields.values()) | {d.timestamp_field}
        # A named group with the name of a field needs no mapping.
        mapping = {**{name: name for name in TARGETS if name in values}, **d.fields}
        for target, path in mapping.items():
            value = pick(values, path)
            if value is not None and not isinstance(value, dict | list):
                event[target] = d.value_map.get(target, {}).get(str(value), value)
        event.update(d.constants)
        event["severity"] = event["severity"] or env.severity
        if d.timestamp_field:
            event["timestamp"] = self._time(pick(values, d.timestamp_field), env) or env.timestamp
        event["fields"] = {
            k: v for k, v in flatten(values).items() if k not in used and k not in mapping
        }
        return event

    def _time(self, value: Any, env: Envelope) -> datetime | None:
        if not self.definition.timestamp_format or value is None:
            return parse_time(value, env.zone)
        try:
            return parse_time(
                datetime.strptime(str(value), self.definition.timestamp_format), env.zone
            )
        except ValueError:
            return None


def check_name(name: str) -> None:
    if name in REGISTRY or name in ("auto", "unknown"):
        raise ValueError(f"There is a built-in parser named {name}.")
