"""The common shape of a security event, and the code that enforces it.

Parsers return a dictionary with some of these fields. normalize() cleans the values and
builds the row that ClickHouse stores, so every source ends up with the same meaning:
user names and hosts are lower-case, addresses are canonical, and unknown words are refused.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any, Literal
from uuid import UUID

FieldType = Literal["text", "word", "ip", "number", "severity"]


@dataclass(frozen=True)
class Field:
    type: FieldType
    description: str
    groupable: bool = True


SEVERITIES = ("informational", "low", "medium", "high", "critical")
CATEGORIES = (
    "authentication", "identity", "network", "threat", "process", "file", "web", "database",
    "cloud", "dns", "configuration", "payment", "system", "other",
)  # fmt: skip
OUTCOMES = ("success", "failure", "unknown")
ACTIONS = (
    "logon", "logoff", "privilege_use", "account_created", "account_changed", "account_deleted",
    "account_locked", "password_changed", "group_member_added", "group_member_removed",
    "connection_allowed", "connection_denied", "connection_closed", "threat_detected",
    "process_start", "process_accessed", "process_injected", "image_loaded", "registry_changed",
    "service_installed", "task_created", "log_cleared", "logging_disabled",
    "file_changed", "web_request", "dns_query", "database_query", "config_changed", "api_call",
    "payment_created", "payment_approved", "payment_released", "payment_rejected",
    "payment_reversed", "beneficiary_changed", "limit_changed", "account_reactivated",
    "customer_record_read", "batch_closed", "key_used", "key_changed",
    "other",
)  # fmt: skip

FIELDS: dict[str, Field] = {
    "source_type": Field("word", "Parser that understood the record, for example linux"),
    "source_name": Field("word", "Configured log source"),
    "collector": Field("word", "Collector that received the record"),
    "vendor": Field("word", "Vendor of the product"),
    "product": Field("word", "Product that wrote the log"),
    "category": Field("word", "Kind of activity: " + ", ".join(CATEGORIES)),
    "action": Field("word", "What happened: " + ", ".join(ACTIONS)),
    "outcome": Field("word", "success, failure or unknown"),
    "severity": Field("severity", "informational, low, medium, high or critical"),
    "event_code": Field("word", "The vendor's own event number or name"),
    "rule_name": Field("word", "Firewall policy, signature or rule named in the log"),
    "message": Field("text", "Readable description", groupable=False),
    "host": Field("word", "Computer or device the event is about"),
    "host_ip": Field("ip", "Address of that computer or device"),
    "user": Field("word", "Acting user, without the domain"),
    "user_domain": Field("word", "Domain of the acting user"),
    "target_user": Field("word", "Account that was changed or used"),
    "src_ip": Field("ip", "Source address"),
    "src_port": Field("number", "Source port"),
    "src_country": Field("word", "Source country, if the log names it"),
    "dst_ip": Field("ip", "Destination address"),
    "dst_port": Field("number", "Destination port"),
    "dst_country": Field("word", "Destination country, if the log names it"),
    "protocol": Field("word", "Transport protocol"),
    "direction": Field("word", "inbound, outbound, internal or external"),
    "bytes_in": Field("number", "Bytes received by the source", groupable=False),
    "bytes_out": Field("number", "Bytes sent by the source", groupable=False),
    "process": Field("word", "Process name"),
    "process_path": Field("word", "Full path of the process"),
    "command_line": Field("text", "Command line", groupable=False),
    "parent_process": Field("word", "Parent process name"),
    "file_path": Field("word", "File"),
    "file_hash": Field("word", "SHA-256, SHA-1 or MD5"),
    "domain": Field("word", "Domain name in a DNS, web or TLS event"),
    "url": Field("text", "Requested URL", groupable=False),
    "http_method": Field("word", "HTTP method"),
    "http_status": Field("number", "HTTP status"),
    "user_agent": Field("text", "User agent", groupable=False),
    "threat_indicator": Field("word", "Known-bad value found in this event"),
    "threat_source": Field("word", "Where that indicator came from"),
    "threat_score": Field("number", "Score of the indicator, 0 to 100", groupable=False),
    "parse_status": Field("word", "parsed, partial or failed"),
}

COLUMNS = [
    "event_id", "timestamp", "received_at", *FIELDS, "raw", "fields", "retention_days",
]  # fmt: skip

_LIMITS = {"message": 4000, "command_line": 8000, "url": 4000, "user_agent": 1000}
MAX_RAW = 32_768
MAX_FIELDS = 80
MAX_FUTURE = timedelta(hours=1)

_EMPTY = frozenset({"", "-", "--", "n/a", "na", "none", "null", "(null)", "unknown", "?"})
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    result = value if isinstance(value, str) else str(value)
    result = result.strip()
    return "" if result.lower() in _EMPTY else _CONTROL.sub(" ", result)


@lru_cache(maxsize=50_000)
def clean_ip(value: str) -> str:
    """The canonical address, or an empty string. Accepts a port, brackets and a zone."""
    candidate = value.strip().strip("[]").split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        host, _, port = candidate.rpartition(":")
        if not port.isdigit():
            return ""
        try:
            address = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return ""
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


# Ranges for documentation count as public: the demo data uses them to stand for the internet.
_DOCUMENTATION = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


@lru_cache(maxsize=50_000)
def is_public(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_global or any(address in network for network in _DOCUMENTATION)


def _direction(src: str, dst: str) -> str:
    if not src or not dst:
        return ""
    return {
        (False, True): "outbound", (True, False): "inbound", (False, False): "internal",
        (True, True): "external",
    }[(is_public(src), is_public(dst))]  # fmt: skip


def _number(value: Any, limit: int) -> int:
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return 0
    return number if 0 <= number <= limit else 0


def split_user(value: str) -> tuple[str, str]:
    """CORP\\Alice and alice@corp.example both become the user alice, so sources correlate."""
    if "\\" in value:
        domain, _, name = value.rpartition("\\")
        return name.lower(), domain.lower()
    if "@" in value:
        name, _, domain = value.partition("@")
        return name.lower(), domain.lower()
    return value.lower(), ""


def severity_name(value: Any) -> str:
    word = str(value).strip().lower()
    return _SEVERITY_WORDS.get(word, "informational")


_SEVERITY_WORDS = {
    **{s: s for s in SEVERITIES},
    "info": "informational", "information": "informational", "debug": "informational",
    "notice": "informational", "notification": "informational", "none": "informational",
    "warning": "low", "warn": "low", "minor": "low", "error": "medium", "err": "medium",
    "major": "high", "alert": "high", "crit": "critical", "emerg": "critical",
    "emergency": "critical", "fatal": "critical", "severe": "high", "moderate": "medium",
}  # fmt: skip


@dataclass(frozen=True)
class Origin:
    """Where a record came from. The same for every record of a source."""

    source_name: str
    collector: str
    retention_days: int = 90


_KINDS = {name: field.type for name, field in FIELDS.items()}
_HIGHEST = {"src_port": 65535, "dst_port": 65535, "http_status": 999, "threat_score": 100}
_BLANK: dict[str, Any] = {
    name: 0 if kind == "number" else "informational" if kind == "severity" else ""
    for name, kind in _KINDS.items()
}


def normalize(
    parsed: dict[str, Any],
    *,
    origin: Origin,
    event_id: UUID,
    received_at: datetime,
    raw: str,
) -> dict[str, Any]:
    """Build a complete, clean row. Unknown keys go into the fields map."""
    row = _BLANK.copy()
    extra: dict[str, str] = {}
    for key, value in (parsed.get("fields") or {}).items():
        if len(extra) >= MAX_FIELDS:
            break
        if cleaned := text(value):
            extra[str(key)[:100]] = cleaned[:2000]

    for name, value in parsed.items():
        kind = _KINDS.get(name)
        if kind is None or value is None or value == "":
            continue
        if kind == "number":
            row[name] = _number(value, _HIGHEST.get(name, 2**63))
        elif kind == "ip":
            row[name] = clean_ip(value) if isinstance(value, str) else ""
            if not row[name] and (kept := text(value)):
                extra.setdefault(name, kept[:200])
        elif kind == "severity":
            row[name] = severity_name(value)
        else:
            row[name] = text(value)[: _LIMITS.get(name, 1000)]

    row["category"] = row["category"] if row["category"] in CATEGORIES else "other"
    row["action"] = row["action"] if row["action"] in ACTIONS else "other"
    row["outcome"] = row["outcome"] if row["outcome"] in OUTCOMES else "unknown"
    row["user"], domain = split_user(row["user"])
    row["user_domain"] = (row["user_domain"] or domain).lower()
    row["target_user"] = split_user(row["target_user"])[0]
    for name in ("host", "domain", "file_hash", "protocol"):
        row[name] = row[name].lower().rstrip(".")
    row["process"] = row["process"].replace("\\", "/").rsplit("/", 1)[-1].lower()
    row["parent_process"] = row["parent_process"].replace("\\", "/").rsplit("/", 1)[-1].lower()
    row["direction"] = row["direction"] or _direction(row["src_ip"], row["dst_ip"])
    row["parse_status"] = row["parse_status"] or "parsed"
    row["source_name"] = origin.source_name
    row["collector"] = origin.collector

    timestamp = parsed.get("timestamp")
    oldest = received_at - timedelta(days=origin.retention_days)
    if not isinstance(timestamp, datetime) or not oldest < timestamp <= received_at + MAX_FUTURE:
        # A wrong clock must not hide an event from searches for "now".
        if isinstance(timestamp, datetime):
            extra["original_timestamp"] = timestamp.isoformat()
        timestamp = received_at
    row.update(
        event_id=event_id, timestamp=timestamp, received_at=received_at,
        raw=raw[:MAX_RAW].replace("\x00", " "), fields=extra, retention_days=origin.retention_days,
    )  # fmt: skip
    return row


def as_list(row: dict[str, Any]) -> list[Any]:
    return [row[name] for name in COLUMNS]
