"""Routing: what happens to an event between parsing and storage.

Rules run in order. "drop" ends the journey, the others change the event and go on:
  retain     store it for another number of days
  tag        add a word to fields.tag, for searches and rules
  aggregate  store repeated events of one batch once, with fields.repeat_count
  forward    also send the original line to another syslog server
"""

import json
import logging
import socket
import threading
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Self
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.core.clickhouse import Database
from app.core.errors import NotFoundError
from app.siem.matcher import Test, compile_query
from app.siem.query import QueryError, lists_of, parse_query
from app.siem.schema import COLUMNS

logger = logging.getLogger("routing")
Action = Literal["drop", "retain", "tag", "aggregate", "forward"]
_INDEX = {name: i for i, name in enumerate(COLUMNS)}
_SAME = ("source_name", "host", "action", "outcome", "user", "src_ip", "dst_ip", "dst_port",
         "protocol", "process", "event_code", "message")  # fmt: skip


class RoutingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80)]
    query: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    action: Action
    position: int = Field(default=100, ge=0, le=9999)
    days: int = Field(default=30, ge=1, le=3650)
    tag: str = Field(default="", max_length=40, pattern=r"^[\w.-]*$")
    host: str = Field(default="", max_length=253, pattern=r"^[A-Za-z0-9.:-]*$")
    port: int = Field(default=514, ge=1, le=65535)
    protocol: Literal["udp", "tcp"] = "tcp"
    is_enabled: bool = True

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        try:
            if lists_of(parse_query(value)):
                raise ValueError("Lists work in searches and rules, not in routing.")
            compile_query(value)
        except QueryError as exc:
            raise ValueError(str(exc)) from exc
        return value

    @model_validator(mode="after")
    def _complete(self) -> Self:
        if self.action == "tag" and not self.tag:
            raise ValueError("tag: is required")
        if self.action == "forward" and not self.host:
            raise ValueError("host: is required")
        return self


class RoutingRule(RoutingInput):
    id: UUID
    updated_by: str = ""
    updated_at: datetime | None = None


_COLUMNS = ["id", "name", "position", "query", "action", "settings", "is_enabled", "is_deleted",
            "updated_by", "updated_at", "version"]  # fmt: skip
_SETTINGS = ("days", "tag", "host", "port", "protocol")


class RoutingService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.routing_rules"

    def all(self, account: Literal["rw", "ingest"] = "rw") -> list[RoutingRule]:
        rows = self.db.query(
            "SELECT id, name, position, query, action, settings, is_enabled, updated_by, "
            f"updated_at FROM {self.table} FINAL WHERE is_deleted = false ORDER BY position, name",
            account=account,
        ).dicts()
        return [RoutingRule(**json.loads(row.pop("settings")), **row) for row in rows]

    def save(self, data: RoutingInput, actor: str, rule_id: UUID | None = None) -> RoutingRule:
        if rule_id and not any(r.id == rule_id for r in self.all()):
            raise NotFoundError("This routing rule does not exist.")
        rule = RoutingRule(id=rule_id or uuid4(), updated_by=actor, updated_at=datetime.now(UTC),
                           **data.model_dump())  # fmt: skip
        self._write(rule)
        return rule

    def delete(self, rule_id: UUID) -> str:
        for rule in self.all():
            if rule.id == rule_id:
                self._write(rule, deleted=True)
                return rule.name
        raise NotFoundError("This routing rule does not exist.")

    def _write(self, r: RoutingRule, *, deleted: bool = False) -> None:
        settings = json.dumps({name: getattr(r, name) for name in _SETTINGS})
        row = [r.id, r.name, r.position, r.query, r.action, settings, r.is_enabled, deleted,
               r.updated_by, r.updated_at or datetime.now(UTC), time.time_ns()]  # fmt: skip
        self.db.insert(self.table, [row], _COLUMNS)


class Forwarder:
    """One connection to another syslog server. It never holds up the storage of events."""

    RETRY_SECONDS = 10

    def __init__(self, host: str, port: int, protocol: str) -> None:
        self.address = (host, port)
        self.protocol = protocol
        self._socket: socket.socket | None = None
        self._retry_at = 0.0

    def send(self, lines: Sequence[str]) -> int:
        """The number of lines that were handed over."""
        if time.monotonic() < self._retry_at:
            return 0
        try:
            if self._socket is None:
                kind = socket.SOCK_STREAM if self.protocol == "tcp" else socket.SOCK_DGRAM
                family = socket.getaddrinfo(*self.address, type=kind)[0][0]
                self._socket = socket.socket(family, kind)
                self._socket.settimeout(3)
                self._socket.connect(self.address)
            for line in lines:
                data = line.replace("\n", " ").encode()
                if self.protocol == "tcp":  # the length in front keeps messages apart
                    self._socket.sendall(b"%d %s" % (len(data), data))
                else:
                    self._socket.send(data[:60_000])
            return len(lines)
        except OSError as exc:
            logger.warning("forward_failed", extra={"host": self.address[0], "error": str(exc)})
            self.close()
            self._retry_at = time.monotonic() + self.RETRY_SECONDS
            return 0

    def close(self) -> None:
        if self._socket:
            self._socket.close()
            self._socket = None


class Router:
    """Applies the rules of one tenant to batches of rows."""

    def __init__(self) -> None:
        self.rules: list[tuple[RoutingRule, Test]] = []
        self.stats: Counter[str] = Counter()
        self._forwarders: dict[tuple[str, int, str], Forwarder] = {}
        self._lock = threading.Lock()

    def load(self, rules: Sequence[RoutingRule]) -> None:
        self.rules = [(r, compile_query(r.query)) for r in rules if r.is_enabled]

    def apply(self, rows: list[list[Any]]) -> list[list[Any]]:
        if not self.rules:
            return rows
        kept: list[list[Any]] = []
        repeated: dict[tuple[Any, ...], list[Any]] = {}
        outgoing: dict[tuple[str, int, str], list[str]] = {}
        for row in rows:
            event = dict(zip(COLUMNS, row, strict=True))
            store = True
            for rule, matches in self.rules:
                if not matches(event):
                    continue
                if rule.action == "drop":
                    self.stats["routed_away"] += 1
                    store = False
                    break
                if rule.action == "retain":
                    row[_INDEX["retention_days"]] = rule.days
                elif rule.action == "tag":
                    fields = dict(row[_INDEX["fields"]])
                    fields["tag"] = " ".join(filter(None, [fields.get("tag", ""), rule.tag]))
                    row[_INDEX["fields"]] = event["fields"] = fields
                elif rule.action == "forward":
                    target: tuple[str, int, str] = (rule.host, rule.port, rule.protocol)
                    outgoing.setdefault(target, []).append(event["raw"])
                elif rule.action == "aggregate":
                    key = tuple(event[name] for name in _SAME)
                    if first := repeated.get(key):
                        self._merge(first, row)
                        self.stats["aggregated"] += 1
                        store = False
                        break
                    repeated[key] = row
            if store:
                kept.append(row)
        for target, lines in outgoing.items():
            self._forward(target, lines)
        return kept

    @staticmethod
    def _merge(first: list[Any], row: list[Any]) -> None:
        fields = dict(first[_INDEX["fields"]])
        fields["repeat_count"] = str(int(fields.get("repeat_count", "1")) + 1)
        first[_INDEX["fields"]] = fields
        for name in ("bytes_in", "bytes_out"):
            first[_INDEX[name]] += row[_INDEX[name]]

    def _forward(self, target: tuple[str, int, str], lines: list[str]) -> None:
        with self._lock:
            forwarder = self._forwarders.setdefault(target, Forwarder(*target))
            sent = forwarder.send(lines)
        self.stats["forwarded"] += sent
        self.stats["forward_failed"] += len(lines) - sent
