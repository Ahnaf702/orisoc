"""From received record to stored row: find the parser, normalize, match indicators.

The same code serves the syslog collector, the HTTP intake, the parser test in the web
interface and the demo data. A record is never lost here: what cannot be parsed is stored
with parse_status 'failed' and its original text.
"""

import hashlib
import ipaddress
import json
import logging
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any
from uuid import UUID, uuid5
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.siem.custom import CustomParser
from app.siem.ioc import extract
from app.siem.parsers import REGISTRY, Envelope, Parsed, Parser, open_envelope
from app.siem.parsers.base import PLUGINS, parse_time, pick
from app.siem.profiles import PROFILES, ProfileParser
from app.siem.protect import Protector
from app.siem.routing import Router
from app.siem.schema import Origin, as_list, clean_ip, normalize
from app.siem.xml_records import load_xml, looks_like_xml, split_xml

logger = logging.getLogger(__name__)

NAMESPACE = UUID("0b8e8a39-5a55-4c54-9b0a-3f6a0f3f9d11")
UNASSIGNED = "Unassigned"
# The regular test event of app/siem/canary.py. The whole line has to look like this, so nothing
# can hide behind the mark.
CHECK_TYPE = "orisoc_check"
# Ubuntu's rsyslog and others write equal lines once: "sshd[7]: message repeated 2 times: [ Failed password ...]".
# A rule that counts ten failures would see three of them, so each one becomes an event of its own.
REPEATED = re.compile(r"\bmessage repeated (\d{1,6}) times: \[ ?(.*)\]\s*$", re.DOTALL)
MAX_REPEATS = 100  # one line must not become a flood. The field "repeated" has the true number.
CHECK_LINE = re.compile(
    r"<134>1 \S{20,35} orisoc-check orisoc-check - - - orisoc_check=([0-9a-f]{32})"
)
# These formats start with their own time, which would be mistaken for a syslog header.
_STANDALONE = ("web", "postgresql", "mysql", "paloalto")
_SPECIFIC_JSON = (
    "banking",
    "card_switch",
    "payment_message",
    "flow",
    "snmp_trap",
    "snmp_poll",
    "suricata",
    "aws_cloudtrail",
    "microsoft_cloud",
    "gcp_audit",
    "okta",
    "windows",
)
# The parsers from here on accept lines of many products, so the profiles of vendors come first.
_AFTER_PROFILES = "linux"
_WRAPPERS = ("Records", "records", "events", "value")
_AGENT_KEYS = frozenset({
    "date", "log", "message", "host", "hostname", "stream", "time", "timestamp", "@timestamp",
    "tag", "file", "path", "source_type", "input", "agent", "ident", "pid", "source", "key",
})  # fmt: skip


def unfold(item: "Incoming") -> tuple["Incoming", int]:
    """The line without "message repeated", and how often it happened."""
    if not isinstance(item.payload, str) or "message repeated" not in item.payload:
        return item, 1
    found = REPEATED.search(item.payload)
    if not found or not int(found[1]):
        return item, 1
    return replace(item, payload=item.payload[: found.start()] + found[2]), int(found[1])


@dataclass(frozen=True)
class Source:
    """A configured log source, as the pipeline needs it."""

    name: str
    parser: str = "auto"
    timezone: str = "UTC"
    retention_days: int = 90
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    signature: str = ""  # header and credential, when the sender signs its requests

    @property
    def zone(self) -> ZoneInfo:
        try:
            return ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError):
            return ZoneInfo("UTC")


@dataclass(frozen=True)
class Incoming:
    payload: str | Mapping[str, Any]
    received_at: datetime
    sender: str = ""
    source: Source | None = None


@dataclass(frozen=True)
class Indicator:
    value: str
    source: str
    score: int


@dataclass
class Batch:
    rows: list[list[Any]] = field(default_factory=list)
    parsed: int = 0
    partial: int = 0
    failed: int = 0
    threats: int = 0


class Pipeline:
    def __init__(
        self, collector: str, default_retention_days: int = 90, protector: Protector | None = None
    ) -> None:
        self.collector = collector
        self.protector = protector or Protector()
        self.fallback = Source(UNASSIGNED, retention_days=default_retention_days)
        self.custom: dict[str, CustomParser] = {}
        self.private: dict[str, CustomParser] = {}  # the mapping of one input
        self._indicators: dict[tuple[str, str], Indicator] = {}
        # Networks of block lists: (version, prefix length) to the first bits of the address.
        self._networks: dict[tuple[int, int], dict[int, Indicator]] = {}
        self.router = Router()
        self._syslog: list[Source] = []
        self._by_sender: dict[str, tuple[int, Source]] = {}

    # --- configuration ---

    @property
    def indicators(self) -> dict[tuple[str, str], Indicator]:
        return self._indicators

    @indicators.setter
    def indicators(self, found: dict[tuple[str, str], Indicator]) -> None:
        networks: dict[tuple[int, int], dict[int, Indicator]] = {}
        for (kind, value), indicator in found.items():
            if kind == "ip" and "/" in value:
                network = ipaddress.ip_network(value, strict=False)
                bits = int(network.network_address) >> (network.max_prefixlen - network.prefixlen)
                networks.setdefault((network.version, network.prefixlen), {})[bits] = indicator
        self._indicators, self._networks = found, networks

    def _in_network(self, value: str) -> Indicator | None:
        if not self._networks:
            return None
        address = ipaddress.ip_address(value)
        for (version, length), networks in self._networks.items():
            if version == address.version and (
                found := networks.get(int(address) >> (address.max_prefixlen - length))
            ):
                return found
        return None

    def set_sources(self, syslog_sources: Iterable[Source], fallback: Source | None = None) -> None:
        self._syslog = list(syslog_sources)
        self._by_sender = {}
        if fallback:
            self.fallback = fallback

    def source_for(self, sender: str) -> Source | None:
        found = self.best_match(sender)
        return found[1] if found else None

    def best_match(self, sender: str) -> tuple[int, Source] | None:
        """The source with the most specific network that holds this sender."""
        if sender in self._by_sender:
            return self._by_sender[sender]
        best: tuple[int, Source] | None = None
        try:
            address = ipaddress.ip_address(clean_ip(sender))
        except ValueError:
            return None
        for source in self._syslog:
            for network in source.networks:
                if (
                    address.version == network.version
                    and address in network
                    and (best is None or network.prefixlen > best[0])
                ):
                    best = (network.prefixlen, source)
        if best:
            if len(self._by_sender) > 10_000:
                self._by_sender.clear()
            self._by_sender[sender] = best
        return best

    @property
    def source_count(self) -> int:
        return len(self._syslog)

    # --- processing ---

    def _named(self, name: str) -> CustomParser | ProfileParser | Parser | None:
        if name == "auto":
            return None
        return (
            self.custom.get(name) or self.private.get(name) or PROFILES.get(name)
            or REGISTRY.get(name)
        )  # fmt: skip

    def process(self, items: Sequence[Incoming], batch_id: UUID) -> Batch:
        batch = Batch()
        for index, received in enumerate(items):
            # Before anything else, so that no secret reaches a parser, the disk or a message.
            item = replace(received, payload=self.protector.clean(received.payload))
            source = item.source or self.source_for(item.sender) or self.fallback
            raw = item.payload if isinstance(item.payload, str) else _dump(item.payload)
            item, times = unfold(item)
            parsed = self.parse(item, source)
            row = normalize(
                parsed,
                origin=Origin(source.name, self.collector, source.retention_days),
                event_id=uuid5(batch_id, str(index)),
                received_at=item.received_at,
                raw=raw,
            )
            if item.sender and not row["host_ip"]:
                row["host_ip"] = clean_ip(item.sender)
            self._match_indicators(row)
            status = row["parse_status"]
            batch.parsed += status == "parsed"
            batch.partial += status == "partial"
            batch.failed += status == "failed"
            batch.threats += bool(row["threat_indicator"])
            if times == 1:
                batch.rows.append(as_list(row))
                continue
            for number in range(1, min(times, MAX_REPEATS) + 1):
                one = {**row, "fields": {**row["fields"], "repeated": str(times), "repeat": str(number)}}  # fmt: skip
                if number > 1:
                    one["event_id"] = uuid5(batch_id, f"{index}.{number}")
                batch.rows.append(as_list(one))
        batch.rows = self.router.apply(batch.rows)
        return batch

    def parse(self, item: Incoming, source: Source) -> Parsed:
        """Parsed fields for one record. Never raises: a parser bug must not lose a log."""
        item = replace(
            item, payload=self.protector.clean(item.payload)
        )  # a second time is the same
        raw = item.payload if isinstance(item.payload, str) else _dump(item.payload)
        if check := CHECK_LINE.fullmatch(raw.strip()):
            return {"source_type": CHECK_TYPE, "message": f"OriSOC check {check[1]}",
                    "category": "system", "action": "other"}  # fmt: skip
        try:
            if isinstance(item.payload, str):
                result = self._parse_line(item.payload, item, source)
            else:
                result = self._parse_record(item.payload, item, source, None)
        except Exception:
            logger.exception("parser_failed", extra={"source": source.name, "start": raw[:200]})
            result = None
        if result is None:
            named = source.parser if source.parser != "auto" else "unknown"
            return {"source_type": named, "message": raw[:4000], "parse_status": "failed",
                    "host": item.sender}  # fmt: skip
        return result

    def _parse_line(self, line: str, item: Incoming, source: Source) -> Parsed | None:
        line = line.strip("\r\n\x00 ")
        env, message = open_envelope(
            line, received_at=item.received_at, zone=source.zone, sender=item.sender
        )
        if message.startswith(("{", "<")) and (record := _load(message)) is not None:
            return self._parse_record(record, item, source, env)
        bare = Envelope(item.received_at, source.zone, item.sender, host=item.sender)

        both = ((message, env), (line, bare))
        if named := self._named(source.parser):
            for content, envelope in both:
                if result := named.parse(content, None, envelope):
                    return result
        for custom in self.custom.values():
            if custom.matches(line, None, env) and (result := custom.parse(message, None, env)):
                return result
        for plugin in (REGISTRY[name] for name in PLUGINS):
            if plugin.matches(message, None, env) and (result := plugin.parse(message, None, env)):
                return result
        if not line.startswith("<"):
            for name in _STANDALONE:
                parser = REGISTRY[name]
                if parser.matches(line, None, bare) and (result := parser.parse(line, None, bare)):
                    return result
        for name, parser in REGISTRY.items():
            if name == _AFTER_PROFILES:
                for profile in PROFILES.find(line, is_record=False):
                    for content, envelope in both:
                        if result := profile.parse(content, None, envelope):
                            return result
            if parser.matches(message, None, env) and (result := parser.parse(message, None, env)):
                return result
        return None

    def _parse_record(
        self, record: Mapping[str, Any], item: Incoming, source: Source, env: Envelope | None
    ) -> Parsed | None:
        env = env or Envelope(item.received_at, source.zone, item.sender)
        text = _dump(record)
        named = self._named(source.parser)
        if named and (result := named.parse(text, record, env)):
            return result
        for custom in self.custom.values():
            if custom.matches(text, record, env) and (result := custom.parse(text, record, env)):
                return result
        for plugin in (REGISTRY[name] for name in PLUGINS):
            if plugin.matches(text, record, env) and (result := plugin.parse(text, record, env)):
                return result
        for name in _SPECIFIC_JSON:
            parser = REGISTRY[name]
            if parser.matches(text, record, env) and (result := parser.parse(text, record, env)):
                return result
        for profile in PROFILES.find(text, is_record=True):
            if result := profile.parse(text, record, env):
                return result
        if (inner := self._unwrap(record, item, source, env)) is not None:
            return inner
        return REGISTRY["json"].parse(text, record, env)

    def _unwrap(
        self, record: Mapping[str, Any], item: Incoming, source: Source, env: Envelope
    ) -> Parsed | None:
        """Agents such as Fluent Bit send the original line inside a small JSON object."""
        if "MESSAGE" in record and "_HOSTNAME" in record:  # systemd journal
            level = str(record.get("PRIORITY") or "6")
            line = (
                f"<{8 + int(level) if level.isdigit() else 14}>1 - {record['_HOSTNAME']} "
                f"{record.get('SYSLOG_IDENTIFIER') or record.get('_COMM') or '-'} "
                f"{record.get('_PID') or '-'} - - {record['MESSAGE']}"
            )
            result = self._parse_line(line, item, source)
            if result and result.get("timestamp") is None:
                result["timestamp"] = _journal_time(record)
            return result
        text = record.get("log") or record.get("message")
        if not isinstance(text, str) or not set(record) <= _AGENT_KEYS:
            return None
        result = self._parse_line(text, item, source)
        if result is None or (result["source_type"] == "syslog" and len(record) > 3):
            return None
        result["timestamp"] = result.get("timestamp") or parse_time(record.get("timestamp"))
        if host := pick(record, "hostname", "host"):
            if not isinstance(host, str):
                return result
            if result.get("host") in ("", None, item.sender):
                result["host"] = host
        return result

    def _match_indicators(self, row: dict[str, Any]) -> None:
        if not self._indicators:
            return
        best: Indicator | None = None
        # A line that no parser understood can still name a known-bad value.
        loose = [] if row["parse_status"] == "parsed" else extract(row["raw"], limit=20)
        for kind, value in (
            ("ip", row["src_ip"]), ("ip", row["dst_ip"]), ("hash", row["file_hash"]),
            ("url", row["url"]), *(("domain", d) for d in _parents(row["domain"])), *loose,
        ):  # fmt: skip
            found = self._indicators.get((kind, value)) if value else None
            if found is None and value and kind == "ip":
                found = self._in_network(value)
            if found and (best is None or found.score > best.score):
                best = found
        if best:
            row["threat_indicator"] = best.value
            row["threat_source"] = best.source
            row["threat_score"] = best.score


def _parents(domain: str) -> list[str]:
    """cdn.bad.example is a match when bad.example is a known indicator."""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)] if domain else []


def _journal_time(record: Mapping[str, Any]) -> Any:
    return parse_time(record.get("__REALTIME_TIMESTAMP") or record.get("date"))


def _dump(value: Any) -> str:
    return json.dumps(value, default=str, ensure_ascii=False, separators=(",", ":"))


def _load(value: str) -> dict[str, Any] | None:
    if value.startswith("<"):
        return load_xml(value)
    if not value.startswith("{"):
        return None
    try:
        loaded = json.loads(value)
    except (ValueError, RecursionError):
        return None
    return loaded if isinstance(loaded, dict) else None


def expand(payload: Any) -> list[str | dict[str, Any]]:
    """Cloud services deliver many records in one object, for example {"Records": [...]}."""
    if isinstance(payload, list):
        return [item for part in payload for item in expand(part)]
    if isinstance(payload, dict):
        for key in _WRAPPERS:
            inner = payload.get(key)
            if isinstance(inner, list) and inner and all(isinstance(i, dict) for i in inner):
                return list(inner)
        return [payload]
    if isinstance(payload, str):
        return [payload] if payload.strip() else []
    return [str(payload)]


def split_body(body: bytes) -> list[str | dict[str, Any]]:
    """The records of an HTTP request: a JSON value, one JSON value per line, XML or lines."""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    if text[0] in "[{":
        try:
            return expand(json.loads(text))
        except (ValueError, RecursionError):
            pass
    if looks_like_xml(text):
        return list(split_xml(text))
    records: list[str | dict[str, Any]] = []
    for line in re.split(r"\r?\n", text):
        loaded = _load(line.strip())
        records.extend(expand(loaded) if loaded is not None else expand(line))
    return records


def content_token(rows_or_payloads: Sequence[Any]) -> str:
    return hashlib.sha256(repr(rows_or_payloads).encode()).hexdigest()[:24]


def with_parser(source: Source, parser: str) -> Source:
    return replace(source, parser=parser)
