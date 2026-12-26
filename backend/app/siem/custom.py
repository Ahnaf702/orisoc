"""Formats that are described instead of programmed.

The definitions come from three places: custom parsers from the web interface, the profiles in
normalizers/ (see profiles.py), and the field mapping of the input "Web API with JSON".

Patterns run on RE2, which has no backtracking: a badly written pattern can be slow to match
nothing, but it cannot hang a collector.
"""

import csv
import io
import json
from collections.abc import Mapping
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
    scale,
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


def _expression(name: str, text: str) -> Any:
    try:
        return re2.compile(text)
    except re2.error as exc:
        raise ValueError(f"{name}: is not a valid RE2 expression: {exc}") from exc


class Condition(BaseModel):
    """When a value matches, some fields get a fixed value: {path: act, is: "(?i)deny", set: ...}"""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    path: str = Field(min_length=1, max_length=100)  # a value of the record, or a field
    pattern: str = Field(alias="is", min_length=1, max_length=500)
    values: dict[str, str] = Field(alias="set", min_length=1, max_length=15)

    _pattern: Any = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _compile(self) -> Self:
        self._pattern = _expression("when", self.pattern)
        return self


class CustomParserDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # cef and leef: the built-in parser reads the line, and this only adds what the vendor means.
    format: Literal["regex", "key_value", "json", "csv", "cef", "leef"]
    match: str = Field(default="", max_length=500)
    pattern: str = Field(default="", max_length=4000)
    fields: dict[str, str] = Field(default_factory=dict, max_length=60)
    constants: dict[str, str] = Field(default_factory=dict, max_length=30)
    value_map: dict[str, dict[str, str]] = Field(default_factory=dict, max_length=20)
    timestamp_field: str = Field(default="", max_length=100)
    timestamp_format: str = Field(default="", max_length=100)
    # For key_value: "a: 1, b: 2" has the separator "," and the assignment ":".
    pair_separator: str = Field(default="", max_length=5)
    pair_assign: str = Field(default="=", min_length=1, max_length=3)
    # Expressions with named groups that take a value apart. The path "message" is everything.
    extract: dict[str, list[str]] = Field(default_factory=dict, max_length=20)
    # The lowest numbers of low, medium, high and critical, for a severity that is a number.
    severity_scale: tuple[float, float, float, float] | None = None
    when: list[Condition] = Field(default_factory=list, max_length=40)

    _extract: Any = PrivateAttr(default=None)
    _match: Any = PrivateAttr(default=None)
    _pattern: Any = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _compile(self) -> Self:
        for name in ("match", "pattern"):
            if text := getattr(self, name):
                setattr(self, f"_{name}", _expression(name, text))
        self._extract = [
            (path, _expression("extract", text)) for path, all_ in self.extract.items()
            for text in all_
        ]  # fmt: skip
        if self.format == "regex" and not (self._pattern and self._pattern.groupindex):
            raise ValueError("pattern: needs at least one named group, such as (?P<src_ip>\\S+)")
        if self.format == "csv" and len(self.columns) < 2:
            raise ValueError("pattern: name the columns in their order, for example time;user;ip")
        for part in ("fields", "constants", "value_map"):
            if unknown := sorted(set(getattr(self, part)) - set(TARGETS)):
                raise ValueError(f"{part}: unknown field {', '.join(unknown)}")
        if unknown := sorted({k for c in self.when for k in c.values} - set(TARGETS)):
            raise ValueError(f"when: unknown field {', '.join(unknown)}")
        for name, words in _WORDS.items():
            given = {self.constants[name]} if name in self.constants else set()
            given |= set(self.value_map.get(name, {}).values())
            given |= {c.values[name] for c in self.when if name in c.values}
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
        read: Parsed | None = None
        if d.format == "regex":
            found = d._pattern.search(message)
            if not found:
                return None
            values = {k: v for k, v in found.groupdict().items() if v is not None}
        elif d.format == "key_value":
            values = {**env.data, **self._pairs(message)}
        elif d.format in ("cef", "leef"):
            read = REGISTRY[d.format].parse(message, None, env)
            if read is None:
                return None
            values = {**{k: v for k, v in read.items() if v}, **read.pop("fields")}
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
        if not values and not d.extract:
            return None

        for path, expression in d._extract:
            text = message if path == "message" else pick(values, path)
            if text is not None and (found := expression.search(_text(text))):
                values = {**values, **{k: v for k, v in found.groupdict().items() if v}}
        if not values:
            return None
        event: Parsed = base(env, self, message[:4000])  # type: ignore[arg-type]
        event["severity"] = ""
        if d.format in ("cef", "leef"):
            event = dict(read or {})
        used = {*d.fields.values(), *d.timestamp_field.split(), *event} - {"message"}
        # A named group with the name of a field needs no mapping.
        mapping = {**{name: name for name in TARGETS if name in values}, **d.fields}
        for target, path in mapping.items():
            value = pick(values, path)
            if value is not None and not isinstance(value, dict | list):
                event[target] = d.value_map.get(target, {}).get(str(value), value)
        if d.severity_scale and event["severity"]:
            event["severity"] = scale(event["severity"], d.severity_scale)
        event.update(d.constants)
        for condition in d.when:
            seen = pick(values, condition.path)
            seen = event.get(condition.path) if seen is None else seen
            if seen is not None and condition._pattern.search(_text(seen)):
                event.update(condition.values)
        event["severity"] = event["severity"] or env.severity
        if d.timestamp_field:
            # "date time" puts two values together.
            parts = [pick(values, path) for path in d.timestamp_field.split()]
            stamp = parts[0] if len(parts) == 1 else " ".join(str(p) for p in parts if p)
            event["timestamp"] = self._time(stamp, env) or event["timestamp"]
        event["fields"] = {
            k: v for k, v in flatten(values).items() if k not in used and k not in mapping
        }
        return event

    def _pairs(self, message: str) -> dict[str, str]:
        d = self.definition
        if not d.pair_separator:
            return key_values(message)
        pairs: dict[str, str] = {}
        for part in message.split(d.pair_separator):
            key, mark, value = part.partition(d.pair_assign)
            if mark and (key := key.strip()) and (value := value.strip().strip('"')):
                pairs.setdefault(key[:100], value)
        return pairs

    def _time(self, value: Any, env: Envelope) -> datetime | None:
        if not self.definition.timestamp_format or value is None:
            return parse_time(value, env.zone)
        try:
            return parse_time(
                datetime.strptime(str(value), self.definition.timestamp_format), env.zone
            )
        except ValueError:
            return None


def _text(value: Any) -> str:
    """For conditions: a list or an object as JSON, everything else as it is."""
    if isinstance(value, Mapping | list):
        return json.dumps(value, default=str, separators=(",", ":"))
    return str(value)


def check_name(name: str) -> None:
    from app.siem.profiles import PROFILES

    if name in REGISTRY or name in PROFILES or name in ("auto", "unknown"):
        raise ValueError(f"There is a built-in parser named {name}.")
