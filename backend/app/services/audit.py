"""Audit records of who did what. The application can add to the log but not change it."""

import json
import logging
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.errors import AppError
from app.core.logging import request_id_var

logger = logging.getLogger("audit")

Outcome = Literal["success", "denied", "failure"]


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
    ) -> None:
        entry = {
            "actor_id": actor_id, "actor_email": actor_email, "actor_role": actor_role,
            "action": action, "resource": resource, "outcome": outcome, "ip": ip,
            "request_id": request_id_var.get(), "details": json.dumps(details or {}, default=str),
        }  # fmt: skip
        try:
            self.db.insert(self.table, [list(entry.values())], list(entry), batch_small_writes=True)
        except AppError:
            # The action already happened, so keep the full record in the application log.
            logger.error("audit_write_failed", extra={"audit": entry})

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
