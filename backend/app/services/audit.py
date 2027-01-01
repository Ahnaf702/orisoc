"""Audit records of who did what. The application can add to the log but not change it.

Each process gives its records a number, so that one that never arrived shows: see
app/compliance/seal.py. A record that the database did not take is kept and written with the next one.
"""

import itertools
import json
import logging
import socket
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.errors import AppError
from app.core.logging import request_id_var

logger = logging.getLogger("audit")

Outcome = Literal["success", "denied", "failure"]
# One sequence for each database that this process writes to.
WRITER = f"{socket.gethostname()[:40]}-{uuid4().hex[:12]}"
_numbers: dict[str, Callable[[], int]] = {}
_waiting: dict[str, deque[dict[str, Any]]] = {}
_lock = threading.Lock()
# Never written down, whatever somebody passes on.
SECRET = (
    "password",
    "secret",
    "token",
    "code",
    "private_key",
    "authorization",
    "cookie",
    "pin",
    "cvv",
)


def _clean(value: Any, name: str = "") -> Any:
    if isinstance(value, dict):
        return {k: _clean(v, str(k).lower()) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v, name) for v in value]
    if (
        isinstance(value, str)
        and value
        and any(name == s or name.endswith(f"_{s}") for s in SECRET)
    ):
        return "***"
    return value


def next_number(table: str) -> int:
    if table not in _numbers:
        _numbers[table] = itertools.count(1).__next__
    return _numbers[table]()


class AuditEntry(BaseModel):
    ts: datetime
    event_id: UUID
    actor_email: str
    actor_role: str
    action: str
    resource: str
    outcome: str
    ip: str
    request_id: str
    details: dict[str, Any]


class AuditPage(BaseModel):
    entries: list[AuditEntry]
    total: int
    page: int
    page_size: int


class AuditService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.audit_log"

    def record(
        self,
        action: str,
        *,
        outcome: Outcome = "success",
        actor_id: str = "",
        actor_email: str = "",
        actor_role: str = "",
        resource: str = "",
        ip: str = "",
        details: dict[str, Any] | None = None,
        session: str = "",
        reason: str = "",
        policy: str = "",
    ) -> None:
        with _lock:
            number = next_number(self.table)
        entry = {
            "actor_id": actor_id, "actor_email": actor_email, "actor_role": actor_role,
            "action": action, "resource": resource, "outcome": outcome, "ip": ip,
            "request_id": request_id_var.get(), "details": json.dumps(_clean(details or {}), default=str),
            "happened_at": datetime.now(UTC), "writer": WRITER, "number": number, "session": session, "reason": reason,
            "policy": policy,
        }  # fmt: skip
        with _lock:
            queue = _waiting.setdefault(self.table, deque(maxlen=10_000))
            batch = [*queue, entry]
            queue.clear()
        try:
            self.db.insert(
                self.table, [list(e.values()) for e in batch], list(entry), batch_small_writes=True
            )
        except AppError:
            # The action already happened. The record waits for the next one, and the application log has it too.
            with _lock:
                _waiting[self.table].extend(batch)
            logger.error(
                "audit_write_failed",
                extra={"audit": {k: str(v) for k, v in entry.items()}, "waiting": len(batch)},
            )

    def count_recent(
        self, action: str, seconds: int, *, actor_email: str, outcome: Outcome | None = None,
        ip: str | None = None,
    ) -> int:  # fmt: skip
        """Shared across API processes, because the log is the counter. An action that ends with a
        dot stands for all that begin with it."""
        match = "startsWith(action, {action:String})" if action.endswith(".") else (
            "action = {action:String}")  # fmt: skip
        where = [match, "ts > now64(3) - toIntervalSecond({seconds:UInt32})",
                 "actor_email = {email:String}"]  # fmt: skip
        params: dict[str, Any] = {"action": action, "seconds": seconds, "email": actor_email}
        if outcome:
            where.append("outcome = {outcome:String}")
            params["outcome"] = outcome
        if ip is not None:
            where.append("ip = {ip:String}")
            params["ip"] = ip
        result = self.db.query(
            f"SELECT count() FROM {self.table} WHERE {' AND '.join(where)}", params, account="rw"
        )
        return int(result.rows[0][0])

    def of_person(self, email: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        kind = "DateTime64(3, 'UTC')"
        return self.db.query(
            f"SELECT ts, action, resource, outcome, ip, details FROM {self.table} "
            f"WHERE actor_email = {{e:String}} AND ts >= {{a:{kind}}} AND ts <= {{b:{kind}}} "
            "ORDER BY ts LIMIT 5000", {"e": email, "a": start, "b": end}, account="rw",
        ).dicts()  # fmt: skip

    def page(
        self, *, page: int, page_size: int, action: str = "", actor: str = "", outcome: str = ""
    ) -> AuditPage:
        where, params = ["1"], {}
        for name, column, value in (
            ("action", "action", action), ("actor", "actor_email", actor),
            ("outcome", "outcome", outcome),
        ):  # fmt: skip
            if value:
                where.append(f"{column} = {{{name}:String}}")
                params[name] = value
        clause = " AND ".join(where)
        rows = self.db.query(
            f"SELECT ts, event_id, actor_email, actor_role, action, resource, outcome, ip, "
            f"request_id, details FROM {self.table} WHERE {clause} ORDER BY ts DESC "
            "LIMIT {limit:UInt32} OFFSET {offset:UInt32}",
            {**params, "limit": page_size, "offset": (page - 1) * page_size},
            account="rw",
        ).dicts()
        total = self.db.query(
            f"SELECT count() FROM {self.table} WHERE {clause}", params, account="rw"
        )
        return AuditPage(
            entries=[AuditEntry(**{**r, "details": json.loads(r["details"])}) for r in rows],
            total=int(total.rows[0][0]), page=page, page_size=page_size,
        )  # fmt: skip
