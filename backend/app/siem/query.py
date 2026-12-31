"""The search language for security events. Detection rules use it as well.

    action:logon outcome:failure src_ip:203.0.113.0/24
    user:alice,bob -host:dc01 severity>=high
    command_line:*-enc* "exact phrase" powershell

Terms are combined with AND, commas inside one term mean OR, and a leading minus excludes.
Words without a field search the original record. Values always become bound parameters.

    action:process_start ( process:certutil.exe command_line:*urlcache* OR process:bitsadmin.exe )

Alternatives of several terms stand in brackets, with spaces around OR and each bracket, so a
bracket inside of a word is still only a character. NOT ( ... ) excludes them.
"""

import ipaddress
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from app.siem.schema import FIELDS, SEVERITIES

MAX_LENGTH = 8000
MAX_TERMS = 80
MAX_DEPTH = 4
ALIASES = {"username": "user", "ip": "src_ip", "source": "source_name", "type": "source_type",
           "hash": "file_hash", "port": "dst_port", "country": "src_country",
           "cmd": "command_line", "indicator": "threat_indicator",
           "code": "event_code"}  # fmt: skip

# normalize() stores these in lower case, so an exact match can use their indexes.
_LOWER_CASE = frozenset({
    "user", "target_user", "host", "domain", "process", "parent_process", "user_domain",
    "file_hash", "protocol", "category", "action", "outcome", "source_type",
})  # fmt: skip

_TERM = re.compile(
    r"""\s*(?P<not>-|NOT\s+)?
    (?:(?P<field>[A-Za-z_][\w.]*)\s?(?P<op>:?>=|:?<=|!=|:?>|:?<|:|=)
       (?P<values>(?:"(?:[^"\\]|\\.)*"|[^\s",]+)?(?:,(?:"(?:[^"\\]|\\.)*"|[^\s",]+))*)
     |(?P<phrase>"(?:[^"\\]|\\.)*")
     |(?P<word>[^\s"]+))""",
    re.VERBOSE,
)
EVENT_ID = "event_id"  # not a field of the log, but analyses refer to events by it
_UUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_VALUE = re.compile(r'"((?:[^"\\]|\\.)*)"|([^,]+)')


# Stands for a star that was written as \* and means the character itself.
_STAR = "\ue000"


class QueryError(ValueError):
    """The message is written for the person who typed the query."""


@dataclass(frozen=True)
class Term:
    field: str  # empty for a search in the original record
    op: str  # ":", "!=", ">", ">=", "<" or "<="
    values: tuple[str, ...]
    negate: bool = False


@dataclass(frozen=True)
class Group:
    """Any of these lists of terms."""

    options: tuple[tuple["Term | Group", ...], ...]
    negate: bool = False


def simple_terms(terms: Iterable[Term | Group]) -> Iterator[Term]:
    """Every term, also those in brackets."""
    for term in terms:
        if isinstance(term, Group):
            for option in term.options:
                yield from simple_terms(option)
        else:
            yield term


def parse_query(text: str) -> list[Term | Group]:
    if len(text) > MAX_LENGTH:
        raise QueryError(f"The search is longer than {MAX_LENGTH} characters.")
    # Of each open bracket: whether it is excluded, the options before, and the current one.
    open_groups: list[tuple[bool, list[tuple[Term | Group, ...]], list[Term | Group]]] = []
    terms: list[Term | Group] = []
    count = position = 0
    text = text.strip()
    while position < len(text):
        match = _TERM.match(text, position)
        if not match or match.end() == position:
            raise QueryError(f"This part could not be read: {text[position : position + 30]}")
        position = match.end()
        negate = bool(match["not"])
        if match["field"]:
            terms.append(_field_term(match, negate))
        elif match["phrase"]:
            if phrase := _unquote(match["phrase"][1:-1]):
                terms.append(Term("", ":", (phrase,), negate))
        elif match["word"].upper() == "AND":
            continue
        elif match["word"] == "(":
            if len(open_groups) == MAX_DEPTH:
                raise QueryError(f"Use at most {MAX_DEPTH} brackets inside of each other.")
            open_groups.append((negate, [], terms))
            terms = []
        elif match["word"].upper() == "OR":
            if not open_groups:
                raise QueryError("OR is written with a comma: user:alice,bob. Put several terms "
                                 "in brackets: ( user:alice host:web01 OR user:bob )")  # fmt: skip
            if not terms:
                raise QueryError("There is nothing before OR.")
            open_groups[-1][1].append(tuple(terms))
            terms = []
        elif match["word"] == ")":
            if not open_groups:
                raise QueryError("A bracket is closed that was not opened.")
            if not terms:
                raise QueryError("There is nothing before the closing bracket.")
            excluded, options, outside = open_groups.pop()
            outside.append(Group((*options, tuple(terms)), excluded))
            terms = outside
            continue
        else:
            terms.append(Term("", ":", (match["word"],), negate))
        count += 1
        if count > MAX_TERMS:
            raise QueryError(f"Use at most {MAX_TERMS} terms.")
    if open_groups:
        raise QueryError("A bracket is not closed. It needs a space before and after it.")
    return terms


def _unquote(value: str) -> str:
    return re.sub(r"\\(.)", lambda m: _STAR if m[1] == "*" else m[1], value)


def _field_term(match: re.Match[str], negate: bool) -> Term:
    name = match["field"].lower()
    name = ALIASES.get(name, name)
    if name.startswith("fields."):
        name = "fields." + match["field"][7:]  # vendors write LogonType, and so does the map
    if not name.startswith("fields.") and name not in FIELDS and name != EVENT_ID:
        raise QueryError(
            f"There is no field named {match['field']}. Put text that has a colon in quotes."
        )
    op = ":" if match["op"] == "=" else match["op"]
    op = op.removeprefix(":") or ":"  # severity:>=high means the same as severity>=high
    if op == "!=":
        op, negate = ":", not negate
    values = tuple(
        _unquote(quoted) if quoted or not plain else plain
        for quoted, plain in _VALUE.findall(match["values"])
    )
    if not values and match["values"] != '""':
        raise QueryError(f"{match['field']}: needs a value. Use * for any value.")
    values = values or ("",)
    if name == EVENT_ID and (bad := [v for v in values if not _UUID.fullmatch(v)]):
        raise QueryError(f"{bad[0]} is not the id of an event.")
    kind = FIELDS[name].type if name in FIELDS else "word"
    if op != ":" and (kind not in ("number", "severity") or len(values) > 1):
        raise QueryError(f"{match['field']} cannot be compared with {op}.")
    if kind == "severity" and (bad := [v for v in values if v.lower() not in SEVERITIES]):
        raise QueryError(f"{bad[0]} is not a severity. Use one of {', '.join(SEVERITIES)}.")
    if kind == "number" and (bad := [v for v in values if not v.isdigit() and v != "*"]):
        raise QueryError(f"{match['field']}: {bad[0]} is not a number.")
    return Term(name, op, values, negate)


class SqlBuilder:
    """Collects parameters, so that several queries can share one statement."""

    def __init__(self, prefix: str = "q") -> None:
        self.prefix = prefix
        self.params: dict[str, Any] = {}

    def bind(self, value: Any, kind: str = "String") -> str:
        if isinstance(value, str):
            value = value.replace(_STAR, "*")
        elif isinstance(value, list):
            value = [v.replace(_STAR, "*") if isinstance(v, str) else v for v in value]
        name = f"{self.prefix}{len(self.params)}"
        self.params[name] = value
        return f"{{{name}:{kind}}}"

    def where(self, terms: Sequence[Term | Group]) -> str:
        return " AND ".join(self._term(t) for t in terms) or "1"

    def _term(self, term: Term | Group) -> str:
        if isinstance(term, Group):
            any_of = " OR ".join(f"({self.where(option)})" for option in term.options)
            return f"NOT ({any_of})" if term.negate else f"({any_of})"
        if not term.field:
            sql = self._text(term.values[0])
        elif term.op != ":":
            kind = "UInt64" if FIELDS[term.field].type == "number" else "String"
            value: Any = int(term.values[0]) if kind == "UInt64" else term.values[0].lower()
            if kind == "String":  # severities are an Enum, which compares by its number
                index = SEVERITIES.index(value)
                sql = f"toInt8(e.severity) {term.op} {self.bind(index, 'Int8')}"
            else:
                sql = f"e.{term.field} {term.op} {self.bind(value, kind)}"
        else:
            exact = [v for v in term.values if not self._is_pattern(term.field, v)]
            parts = [self._pattern(term.field, v) for v in term.values if v not in exact]
            if exact:
                parts.insert(0, self._exact(term.field, exact))
            sql = parts[0] if len(parts) == 1 else f"({' OR '.join(parts)})"
        return f"NOT ({sql})" if term.negate else sql

    @staticmethod
    def _is_pattern(name: str, value: str) -> bool:
        return "*" in value or (name in FIELDS and FIELDS[name].type == "ip" and "/" in value)

    def _column(self, name: str) -> str:
        if name.startswith("fields."):
            return f"e.fields[{self.bind(name.removeprefix('fields.'))}]"
        return f"e.{name}"

    def _exact(self, name: str, values: list[str]) -> str:
        column = self._column(name)
        if name == EVENT_ID:
            return f"{column} IN {self.bind(values, 'Array(UUID)')}"
        kind = FIELDS[name].type if name in FIELDS else "word"
        if kind == "number":
            return f"{column} IN {self.bind([int(v) for v in values], 'Array(UInt64)')}"
        if kind == "severity":
            return (
                f"toString({column}) IN {self.bind([v.lower() for v in values], 'Array(String)')}"
            )
        if name in _LOWER_CASE:
            return f"{column} IN {self.bind([v.lower() for v in values], 'Array(String)')}"
        if kind == "ip":
            return f"{column} IN {self.bind(values, 'Array(String)')}"
        return f"lower({column}) IN {self.bind([v.lower() for v in values], 'Array(String)')}"

    def _pattern(self, name: str, value: str) -> str:
        column = self._column(name)
        kind = FIELDS[name].type if name in FIELDS else "word"
        if value == "*":
            return f"{column} != 0" if kind in ("number", "severity") else f"{column} != ''"
        if kind == "ip" and "/" in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise QueryError(f"{value} is not a network.") from exc
            bound = self.bind(str(network))
            return f"({column} != '' AND isIPAddressInRange({column}, {bound}))"
        like = "".join("%" if c == "*" else f"\\{c}" if c in "%_\\" else c for c in value.lower())
        return f"lower(toString({column})) LIKE {self.bind(like)}"

    def _text(self, value: str) -> str:
        """Whole words use the full-text index. A star searches for any part of the text."""
        if "*" in value:
            like = "".join(
                "%" if c == "*" else f"\\{c}" if c in "%_\\" else c for c in f"*{value.lower()}*"
            )
            return f"lower(e.raw) LIKE {self.bind(like)}"
        if not re.search(r"[A-Za-z0-9]", value):
            return f"position(e.raw, {self.bind(value)}) > 0"
        words = f"hasAllTokens(e.raw, {self.bind(value)})"
        if re.fullmatch(r"[A-Za-z0-9]+", value):
            return words
        # Several words, or punctuation inside: the index narrows, the position decides.
        return f"({words} AND positionCaseInsensitiveUTF8(e.raw, {self.bind(value)}) > 0)"


def quote(value: str) -> str:
    """The value as it has to be written in a query."""
    if re.fullmatch(r"[\w.:/@\\+-]+", value) and not value.startswith("-"):
        return value
    escaped = re.sub(r'([\\"*])', r"\\\1", value)
    return f'"{escaped}"'


def field_query(name: str, value: str) -> str:
    return f"{name}:{quote(value)}"
