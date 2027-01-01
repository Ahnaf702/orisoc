"""The search language, evaluated in memory instead of in ClickHouse.

Routing decides about events before they are stored, and rule tests run without a database. Both
give the same answer as the SQL in query.py; a test compares the two.
"""

import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping
from functools import lru_cache
from typing import Any

import re2

from app.siem.query import (
    _LIST,
    _STAR,
    EVENT_ID,
    Group,
    QueryError,
    Term,
    lists_of,
    parse_query,
    simple_terms,
)
from app.siem.schema import FIELDS, SEVERITIES

Event = Mapping[str, Any]
Test = Callable[[Event], bool]
_COMPARE: dict[str, Callable[[int, int], bool]] = {
    ">": lambda a, b: a > b, ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
}  # fmt: skip


def compile_query(query: str) -> Test:
    return _all([_term(t) for t in parse_query(query)])


@lru_cache(maxsize=2000)
def compile_terms(query: str, names: tuple[str, ...]) -> Test:
    """Only the terms about these fields. The full query cannot match where this one does not."""
    return _all([_term(t) for t in _only(parse_query(query), names)])


def _only(terms: Iterable[Term | Group], names: tuple[str, ...]) -> list[Term | Group]:
    found: list[Term | Group] = []
    for term in terms:
        if not isinstance(term, Group):
            if term.field in names and not any(v.startswith(_LIST) for v in term.values):
                found.append(term)
        elif not lists_of([term]) and all(t.field in names for t in simple_terms([term])):
            found.append(term)
        elif not term.negate:  # without a part, an exclusion would exclude too much
            found.append(Group(tuple(tuple(_only(option, names)) for option in term.options)))
    return found


def _all(tests: list[Test]) -> Test:
    return lambda event: all(test(event) for test in tests)


def _read(name: str) -> Callable[[Event], Any]:
    if name.startswith("fields."):
        key = name.removeprefix("fields.")
        return lambda event: (event.get("fields") or {}).get(key, "")
    if name == EVENT_ID:
        return lambda event: str(event.get(name) or "")
    blank: Any = 0 if FIELDS[name].type == "number" else ""
    return lambda event: event.get(name) or blank


def _term(term: Term | Group) -> Test:
    if isinstance(term, Group):
        options = [_all([_term(t) for t in option]) for option in term.options]
        test: Test = lambda event: any(option(event) for option in options)  # noqa: E731
    else:
        test = _positive(term)
    return (lambda event: not test(event)) if term.negate else test


def _positive(term: Term) -> Test:
    if not term.field:
        return _text(term.values[0])
    read = _read(term.field)
    kind = FIELDS[term.field].type if term.field in FIELDS else "word"
    if term.op == "=~":
        expression = re2.compile(term.values[0])
        return lambda event: bool(expression.search(str(read(event))))
    if term.op != ":" and term.field not in FIELDS:
        return _source_number(read, term.op, float(term.values[0]))
    if term.op != ":":
        compare = _COMPARE[term.op]
        if kind == "number":
            limit = int(term.values[0])
            return lambda event: compare(int(read(event)), limit)
        level = SEVERITIES.index(term.values[0].lower())
        return lambda event: compare(SEVERITIES.index(read(event) or "informational"), level)
    options = [_value(read, kind, v) for v in term.values]
    return options[0] if len(options) == 1 else lambda event: any(o(event) for o in options)


def _source_number(read: Callable[[Event], Any], op: str, limit: float) -> Test:
    def test(event: Event) -> bool:
        try:
            found = float(read(event))
        except (TypeError, ValueError):
            return False
        return bool(_COMPARE[op](found, limit))  # type: ignore[arg-type]

    return test


def _value(read: Callable[[Event], Any], kind: str, value: str) -> Test:
    if value.startswith(_LIST):
        # The lists are in the database. A test of a rule says with _lists on which ones an event is.
        return lambda event: value[1:] in (event.get("_lists") or ())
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
