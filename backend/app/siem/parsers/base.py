"""Parser registry, the syslog envelope, and helpers shared by the parsers.

A parser is a class with a name, a test for "is this mine?" and a parse method. Adding a
module that uses @register is all it takes to support another format.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, tzinfo
from typing import Any, ClassVar

from app.siem import patterns

Record = Mapping[str, Any]
Parsed = dict[str, Any]


@dataclass(frozen=True)
class Envelope:
    """What the transport tells about a message, before anyone looks at its content."""

    received_at: datetime
    zone: tzinfo = UTC
    sender: str = ""
    host: str = ""
    program: str = ""
    pid: str = ""
    severity: str = ""
    timestamp: datetime | None = None
    data: Mapping[str, str] = field(default_factory=dict)  # RFC 5424 structured data


class Parser:
    name: ClassVar[str]
    title: ClassVar[str]
    vendor: ClassVar[str] = ""
    product: ClassVar[str] = ""
    #: Raise it when the same line gives other fields than before. Rules may depend on them.
    version: ClassVar[int] = 1
    #: One real-looking line, used by the documentation, the interface and the tests.
    sample: ClassVar[str]

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        raise NotImplementedError

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        """Return normalized fields, or None when the content is not understood after all."""
        raise NotImplementedError


REGISTRY: dict[str, Parser] = {}
# Parsers from PLUGINS_DIR. They are asked before the built-in ones.
PLUGINS: list[str] = []


def register(cls: type[Parser]) -> type[Parser]:
    if cls.name in REGISTRY:
        raise ValueError(f"There are two parsers named {cls.name}")
    REGISTRY[cls.name] = cls()
    return cls


# --- syslog envelope -------------------------------------------------------------------------

_PRI = patterns.compile(r"^<(\d{1,3})>")
_RFC5424 = patterns.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) ")
_ISO = patterns.compile(
    r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?) +(\S+) +"
)
_BSD = patterns.compile(
    r"^([A-Z][a-z]{2}) +(\d{1,2})(?: (\d{4}))? (\d\d):(\d\d):(\d\d)(?:\.\d+)? +"
)
_CISCO_PREFIX = patterns.compile(
    r"^(?:\d+: )?(?:(\S+): )?[*.]?([A-Z][a-z]{2}) +(\d{1,2})(?: (\d{4}))? "
    r"(\d\d):(\d\d):(\d\d)(?:\.\d+)?(?: [A-Z]{2,5})?: %"
)
_TAG = patterns.compile(r"^([A-Za-z0-9_./()@-]{1,64})(?:\[(\d{1,10})\])?: ?")
_SD = patterns.compile(r'\[([^\s\]="]{1,64})((?: [^\s=\]"]{1,64}="(?:[^"\\]|\\.)*")*)\]')
_SD_PARAM = patterns.compile(r' ([^\s=\]"]{1,64})="((?:[^"\\]|\\.)*)"')
MAX_ELEMENTS = 20  # of structured data
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}  # fmt: skip
_SEVERITIES = (
    "critical", "critical", "critical", "medium", "low", "informational", "informational",
    "informational",
)  # fmt: skip


def _bsd_time(
    month: str, day: str, year: str | None, clock: tuple[str, str, str], received: datetime,
    zone: tzinfo,
) -> datetime | None:  # fmt: skip
    """Old syslog has no year, so take the one that puts the time closest to arrival."""
    if month not in _MONTHS:
        return None
    local = received.astimezone(zone)
    years = [int(year)] if year else [local.year - 1, local.year, local.year + 1]
    found = []
    for candidate in years:
        try:
            hour, minute, second = (int(part) for part in clock)
            found.append(
                datetime(candidate, _MONTHS[month], int(day), hour, minute, second, tzinfo=zone)
            )
        except ValueError:
            continue
    if not found:
        return None
    return min(found, key=lambda t: abs(t - received)).astimezone(UTC)


def parse_time(value: Any, zone: tzinfo = UTC) -> datetime | None:
    """ISO 8601 text, or seconds, milliseconds, microseconds or nanoseconds since 1970."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=zone).astimezone(UTC)
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float) or (isinstance(value, str) and _is_number(value)):
        number = float(value)
        while number > 1e11:
            number /= 1000
        try:
            return datetime.fromtimestamp(number, UTC) if number > 1e8 else None
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip().replace(",", ".")
    try:
        # Python reads up to microseconds; Windows and Cloud logs have up to nine digits.
        moment = datetime.fromisoformat(patterns.sub(r"(\.\d{6})\d+", r"\1", text))
    except ValueError:
        if (found := _written_out(text)) is None:
            return None
        moment = found
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=zone)
    return moment.astimezone(UTC)


_WRITTEN = patterns.compile(
    r"^([A-Z][a-z]{2}) +(\d{1,2}),? (\d{4}) (\d\d):(\d\d):(\d\d)(?:\.\d+)?(?: ?(Z|UTC|GMT|[+-]\d\d:?\d\d))?$"
)


def _written_out(text: str) -> datetime | None:
    """CEF also allows times such as "Dec 25 2026 10:15:00 UTC"."""
    if not (match := _WRITTEN.match(text)) or match[1] not in _MONTHS:
        return None
    zone = {"Z": "+00:00", "UTC": "+00:00", "GMT": "+00:00"}.get(match[7] or "", match[7] or "")
    try:
        return datetime.fromisoformat(
            f"{match[3]}-{_MONTHS[match[1]]:02}-{int(match[2]):02}T{match[4]}:{match[5]}:{match[6]}{zone}"
        )
    except ValueError:
        return None


def _is_number(value: str) -> bool:
    return bool(re.fullmatch(r"\d{9,19}(?:\.\d+)?", value))


def open_envelope(
    line: str, *, received_at: datetime, zone: tzinfo = UTC, sender: str = ""
) -> tuple[Envelope, str]:
    """Split a syslog line into its envelope and message. Accepts RFC 5424, RFC 3164, the ISO
    time variant that rsyslog sends, Cisco's variants, and lines without any header."""
    rest = line
    severity = ""
    if match := _PRI.match(rest):
        code = int(match[1])
        severity = _SEVERITIES[code % 8] if code <= 191 else ""
        rest = rest[match.end() :]

    if match := _RFC5424.match(rest):
        stamp, host, program, pid, _msgid = match.groups()
        rest = rest[match.end() :]
        data: dict[str, str] = {}
        if rest.startswith("-"):
            rest = rest[1:]
        else:
            for _ in range(MAX_ELEMENTS):
                if not (found := _SD.match(rest)):
                    break
                for key, value in _SD_PARAM.findall(found[2]):
                    data[key] = patterns.sub(r"\\(.)", r"\1", value)
                rest = rest[found.end() :]
        return Envelope(
            received_at, zone, sender, _dash(host), _dash(program), _dash(pid), severity,
            parse_time(stamp, zone), data,
        ), rest.strip().removeprefix("\ufeff")  # fmt: skip

    host = ""
    timestamp: datetime | None = None
    if match := _CISCO_PREFIX.match(rest):
        host = match[1] or ""
        timestamp = _bsd_time(match[2], match[3], match[4], (match[5], match[6], match[7]),
                              received_at, zone)  # fmt: skip
        rest = rest[match.end() - 1 :]
    elif match := _ISO.match(rest):
        timestamp, host = parse_time(match[1], zone), match[2]
        rest = rest[match.end() :]
    elif match := _BSD.match(rest):
        timestamp = _bsd_time(match[1], match[2], match[3], (match[4], match[5], match[6]),
                              received_at, zone)  # fmt: skip
        rest = rest[match.end() :]
        # A program that writes to the local log often leaves out the host: "haproxy[812]: ...".
        local = patterns.match(r"[\w./-]+\[\d+\]: ", rest)
        if not rest.startswith("%") and not local and (split := patterns.match(r"(\S+) +", rest)):
            host = split[1].rstrip(":")
            rest = rest[split.end() :].removeprefix(": ")
    program = pid = ""
    if not rest.startswith(("CEF:", "LEEF:", "%", "{")) and (match := _TAG.match(rest)):
        program, pid = match[1], match[2] or ""
        rest = rest[match.end() :]
    return Envelope(
        received_at, zone, sender, host, program, pid, severity, timestamp
    ), rest.strip()


def _dash(value: str) -> str:
    return "" if value == "-" else value


# --- helpers ---------------------------------------------------------------------------------

_KV = patterns.compile(r'([A-Za-z_][\w.\-]{0,63})=(?:"((?:[^"\\]|\\.)*)"|([^\s"]*))')


def key_values(message: str) -> dict[str, str]:
    """key=value pairs, with or without double quotes."""
    return {
        key: patterns.sub(r'\\(["\\])', r"\1", quoted) if quoted else plain
        for key, quoted, plain in _KV.findall(message)
    }


def pick(record: Any, *paths: str) -> Any:
    """The first value that exists. A path is dotted: 'source.ip' also finds {"source.ip": x}."""
    for path in paths:
        if isinstance(record, Mapping) and path in record:
            value = record[path]
            if value not in (None, "", [], {}):
                return value
        value = record
        parts = path.split(".")
        for index, part in enumerate(parts):
            if isinstance(value, Mapping) and (rest := ".".join(parts[index:])) in value:
                value = value[rest]  # the name itself has dots
                break
            if isinstance(value, list) and part.isdigit():
                value = value[int(part)] if int(part) < len(value) else None
            elif isinstance(value, Mapping):
                value = value.get(part)
            else:
                value = None
            if value is None:
                break
        if value not in (None, "", [], {}):
            return value
    return None


def flatten(record: Record, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in record.items():
        name = f"{prefix}{key}"
        if isinstance(value, Mapping) and depth < 5:
            result.update(flatten(value, name + ".", depth + 1))
        elif isinstance(value, list | tuple):
            result[name] = ", ".join(str(v) for v in value[:20] if not isinstance(v, Mapping))
        else:
            result[name] = value
    return result


def scale(value: Any, steps: tuple[float, float, float, float]) -> str:
    """A numeric vendor severity, by the lowest value of low, medium, high and critical."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "informational"
    names = ("low", "medium", "high", "critical")
    found = "informational"
    for name, lowest in zip(names, steps, strict=True):
        if number >= lowest:
            found = name
    return found


def base(env: Envelope, parser: Parser, message: str) -> Parsed:
    return {
        "source_type": parser.name, "vendor": parser.vendor, "product": parser.product,
        "timestamp": env.timestamp, "host": env.host or env.sender, "severity": env.severity,
        "process": env.program, "message": message, "category": "system", "action": "other",
    }  # fmt: skip


__all__ = ["REGISTRY", "Envelope", "Parsed", "Parser", "Record", "base", "flatten",
           "key_values", "open_envelope", "parse_time", "pick", "register", "scale",
           ]  # fmt: skip
