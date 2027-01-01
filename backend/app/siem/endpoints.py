"""Questions to a computer while it runs, such as "which programs listen on the network?".

OriSOC has no agent of its own. It asks through Fleet, which manages osquery. There are only
prepared questions, and each is a SELECT: nothing on the computer changes. Values of people go into
a question only after a check of their form, and never as SQL.
"""

import json
import re
import time
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx
from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import BadRequestError, NotFoundError
from app.core.postgres import Postgres
from app.services.credentials import CredentialService
from app.services.store import Store
from app.siem.outside import Outside, OutsideError, check_address

MAX_ROWS = 1000


@dataclass(frozen=True)
class Question:
    title: str
    sql: str
    parameters: dict[str, str]  # name: the form that a value has to have


_PATH = r"[A-Za-z0-9 _./:\\()-]{1,200}"
QUESTIONS: dict[str, Question] = {
    "processes": Question("Programs that run now", "SELECT pid, parent, name, path, cmdline, start_time, uid "
                          "FROM processes ORDER BY start_time DESC LIMIT 1000", {}),
    "process_by_name": Question("One program by its name", "SELECT pid, parent, name, path, cmdline, "
                                "start_time, uid FROM processes WHERE lower(name) = lower('{name}') LIMIT 200",
                                {"name": r"[A-Za-z0-9 _.()-]{1,100}"}),
    "listening": Question("Programs that listen on the network", "SELECT p.name, p.path, l.port, l.protocol, "
                          "l.address, l.pid FROM listening_ports l JOIN processes p ON p.pid = l.pid "
                          "WHERE l.port > 0 LIMIT 1000", {}),
    "connections": Question("Connections to an address", "SELECT p.name, p.path, s.remote_address, "
                            "s.remote_port, s.local_port, s.state, s.pid FROM process_open_sockets s JOIN "
                            "processes p ON p.pid = s.pid WHERE s.remote_address = '{address}' LIMIT 500",
                            {"address": r"[0-9a-fA-F.:]{2,45}"}),
    "logged_in": Question("Who is signed in", "SELECT user, host, tty, time, type FROM logged_in_users "
                          "LIMIT 200", {}),
    "file": Question("A file and its hash", "SELECT f.path, f.size, f.mtime, f.btime, f.uid, h.sha256 FROM "
                     "file f JOIN hash h ON h.path = f.path WHERE f.path = '{path}' LIMIT 5", {"path": _PATH}),
    "startup": Question("What starts with the computer", "SELECT name, path, source, status, username FROM "
                        "startup_items LIMIT 500", {}),
    "accounts": Question("Local accounts", "SELECT username, uid, gid, directory, shell FROM users LIMIT 500", {}),
    "system": Question("The system and how long it runs", "SELECT o.name, o.version, o.platform, u.total_seconds "
                       "FROM os_version o, uptime u", {}),
}  # fmt: skip


class EndpointConnection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_enabled: bool = False
    address: str = Field(max_length=500)
    credential: str = Field(
        min_length=1, max_length=100
    )  # a token of an account that may only observe


class AskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    connection: str = Field(min_length=1, max_length=120)
    computer: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
    question: str = Field(max_length=40)
    parameters: dict[str, str] = Field(default_factory=dict, max_length=5)
    case_id: UUID | None = None


def statement(question: str, parameters: dict[str, str]) -> str:
    found = QUESTIONS.get(question)
    if found is None:
        raise BadRequestError("There is no such question.")
    if set(parameters) != set(found.parameters):
        raise BadRequestError(
            f"This question needs: {', '.join(found.parameters) or 'nothing more'}."
        )
    sql = found.sql
    for name, form in found.parameters.items():
        if not re.fullmatch(form, parameters[name]) or "'" in parameters[name]:
            raise BadRequestError(f"{name}: this value is not allowed here.")
        sql = sql.replace("{" + name + "}", parameters[name])
    return sql


class EndpointService:
    def __init__(
        self,
        pg: Postgres,
        credentials: CredentialService,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.pg, self.credentials, self._transport = pg, credentials, transport
        self.connections = Store(pg, "endpoint_connection", EndpointConnection, "connection")

    @staticmethod
    def check(data: EndpointConnection) -> None:
        check_address(data.address)

    def ask(self, data: AskInput, actor: str) -> dict[str, Any]:
        """Waits for the answer, which the other side ends after about 25 seconds."""
        connection = self.connections.named(data.connection)
        if connection is None or not connection.data.is_enabled:
            raise BadRequestError("This connection does not exist, or it is turned off.")
        sql = statement(data.question, data.parameters)
        secret = self.credentials.value(connection.data.credential)
        if not secret:
            raise BadRequestError(f"There is no credential named {connection.data.credential}.")
        outside = Outside("Fleet", connection.data.address, {"Authorization": f"Bearer {secret}"},
                          timeout=45, transport=self._transport)  # fmt: skip
        started, status, problem, rows = time.perf_counter(), "answered", "", list[Any]()
        try:
            reply = outside.send(
                "POST", f"/api/v1/fleet/hosts/{data.computer}/query", {"query": sql}
            )
            if reply.get("status") == "offline":
                status, problem = "offline", "The computer is not connected."
            elif reply.get("error"):
                status, problem = "failed", str(reply["error"])[:500]
            elif reply.get("rows") is None:
                status, problem = "failed", "The computer did not answer in time."
            else:
                rows = list(reply["rows"])
        except OutsideError as exc:
            status, problem = "failed", exc.message
        finally:
            outside.close()
        shown = [{str(k)[:100]: str(v)[:2000] for k, v in r.items()} for r in rows[:MAX_ROWS]
                 if isinstance(r, dict)]  # fmt: skip
        row = self.pg.one(
            "INSERT INTO endpoint_questions (connection, template, parameters, statement, status, row_count, "
            "is_cut, answer, problem, case_id, asked_by, duration_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, "
            "%s, %s, %s, %s) RETURNING *",
            [data.connection, data.question, Json({**data.parameters, "computer": data.computer}), sql, status,
             len(rows), len(rows) > len(shown), Json(json.loads(json.dumps(shown))), problem, data.case_id, actor,
             round((time.perf_counter() - started) * 1000)])  # fmt: skip
        return {k: v for k, v in dict(row or {}).items() if k != "tenant"}

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT id, connection, template, parameters, status, row_count, is_cut, problem, case_id, "
            "asked_by, asked_at, duration_ms FROM endpoint_questions ORDER BY asked_at DESC LIMIT %s",
            [limit])]  # fmt: skip

    def get(self, question_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM endpoint_questions WHERE id = %s", [question_id])
        if row is None:
            raise NotFoundError("This question does not exist.")
        return {k: v for k, v in row.items() if k != "tenant"}
