"""The search language, evaluated in memory instead of in ClickHouse.

Routing decides about events before they are stored, and rule tests run without a database. Both
give the same answer as the SQL in query.py; a test compares the two.
"""

import ipaddress
import re
from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Any

from app.siem.query import _STAR, EVENT_ID, QueryError, Term, parse_query
from app.siem.schema import FIELDS, SEVERITIES

Event = Mapping[str, Any]
Test = Callable[[Event], bool]
_COMPARE: dict[str, Callable[[int, int], bool]] = {
    ">": lambda a, b: a > b, ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
}  # fmt: skip


def compile_query(query: str) -> Test:
    tests = [_term(t) for t in parse_query(query)]
    return lambda event: all(test(event) for test in tests)


@lru_cache(maxsize=2000)
def compile_terms(query: str, names: tuple[str, ...]) -> Test:
    """Only the terms about these fields. The full query cannot match where this one does not."""
    tests = [_term(t) for t in parse_query(query) if t.field in names]
    return lambda event: all(test(event) for test in tests)


def _read(name: str) -> Callable[[Event], Any]:
    if name.startswith("fields."):
        key = name.removeprefix("fields.")
        return lambda event: (event.get("fields") or {}).get(key, "")
    if name == EVENT_ID:
        return lambda event: str(event.get(name) or "")
    blank: Any = 0 if FIELDS[name].type == "number" else ""
    return lambda event: event.get(name) or blank


def _term(term: Term) -> Test:
    test = _positive(term)
    return (lambda event: not test(event)) if term.negate else test


def _positive(term: Term) -> Test:
    if not term.field:
        return _text(term.values[0])
    read = _read(term.field)
    kind = FIELDS[term.field].type if term.field in FIELDS else "word"
    if term.op != ":":
        compare = _COMPARE[term.op]
        if kind == "number":
            limit = int(term.values[0])
            return lambda event: compare(int(read(event)), limit)
        level = SEVERITIES.index(term.values[0].lower())
        return lambda event: compare(SEVERITIES.index(read(event) or "informational"), level)
    options = [_value(read, kind, v) for v in term.values]
    return options[0] if len(options) == 1 else lambda event: any(o(event) for o in options)


def _value(read: Callable[[Event], Any], kind: str, value: str) -> Test:
    if value == "*":
        if kind == "severity":
            return lambda event: (read(event) or "informational") != "informational"
        return lambda event: read(event) not in ("", 0)
    if kind == "ip" and "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise QueryError(f"{value} is not a network.") from exc
        return lambda event: bool(read(event)) and _inside(str(read(event)), network)
    if "*" in value:
        pattern = _wildcard(value)
        return lambda event: bool(pattern.fullmatch(str(read(event)).lower()))
    wanted = value.replace(_STAR, "*").lower()
    if kind == "number":
        return lambda event: int(read(event)) == int(wanted)
    if kind == "severity":
        return lambda event: (read(event) or "informational") == wanted
    return lambda event: str(read(event)).lower() == wanted


def _wildcard(value: str) -> re.Pattern[str]:
    parts = [re.escape(p.replace(_STAR, "*")) for p in value.lower().split("*")]
    return re.compile(".*".join(parts), re.DOTALL)


def _inside(address: str, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        return ipaddress.ip_address(address) in network
    except ValueError:
        return False


def _text(value: str) -> Test:
    if "*" in value:
        pattern = _wildcard(f"*{value}*")
        return lambda event: bool(pattern.fullmatch(str(event.get("raw") or "").lower()))
    wanted = value.replace(_STAR, "*").lower()
    if re.fullmatch(r"[a-z0-9]+", wanted):
        # A whole word, as in the full-text index.
        word = re.compile(rf"(?<![a-z0-9]){wanted}(?![a-z0-9])")
        return lambda event: bool(word.search(str(event.get("raw") or "").lower()))
    return lambda event: wanted in str(event.get("raw") or "").lower()
