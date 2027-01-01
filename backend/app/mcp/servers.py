"""Servers of threat intelligence that speak MCP, and that an administrator approved.

A server is added as a draft. OriSOC asks it for its name and its tools, a person chooses the tools
for lookups, and a second person approves. From then on each tool is pinned: when its description,
its arguments or the name of the server change by one letter, it is not asked any more until
somebody approves it again. Only public addresses, domains, hashes and, when allowed, URLs without
their query leave OriSOC. What comes back is data, and nobody follows what it says.
"""

import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import httpx
from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from app.core.errors import BadRequestError, ConflictError, ForbiddenError
from app.core.postgres import Postgres
from app.mcp.protocol import McpClient, McpError, clean, fingerprint
from app.services.credentials import CredentialService
from app.services.store import Record, Store
from app.siem.intel import IndicatorType, IntelError, IntelResult, RateLimiter
from app.siem.outside import check_address

VERDICTS = {
    "malicious": "malicious",
    "suspicious": "suspicious",
    "harmless": "harmless",
    "clean": "harmless",
    "benign": "harmless",
    "unknown": "unknown",
    "undetected": "unknown",
}
LOOK_AGAIN = 300  # seconds after which the tools of a server are compared again


class ServerInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=500)
    credential: str = Field(default="", max_length=80)  # its value becomes the bearer token
    tool: str = Field(default="", max_length=128)  # that looks up one value
    argument: str = Field(default="value", pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,60}$")
    type_argument: str = Field(
        default="", pattern=r"^([A-Za-z_][A-Za-z0-9_]{0,60})?$"
    )  # when the tool wants the kind too
    kinds: list[IndicatorType] = Field(default=["ip", "domain", "hash"], min_length=1)
    marking: str = Field(default="", max_length=120)  # what its terms say about passing it on
    per_minute: int = Field(default=10, ge=1, le=600)
    per_day: int = Field(default=1000, ge=1, le=1_000_000)
    timeout_seconds: int = Field(default=15, ge=1, le=60)
    approved_until: AwareDatetime | None = None

    @field_validator("url")
    @classmethod
    def _address(cls, value: str) -> str:
        try:
            return check_address(value)
        except BadRequestError as exc:
            raise ValueError(exc.message) from exc


class Server(ServerInput):
    identity: dict[str, str] = {}  # the name and version that it gave
    definition: dict[str, Any] = {}  # of the chosen tool, as it was approved
    sha256: str = ""
    added_by: str = ""
    approved_by: str = ""


class McpServers:
    def __init__(
        self,
        pg: Postgres,
        credentials: CredentialService,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.pg, self.credentials, self.transport = pg, credentials, transport
        self.store = Store(pg, "mcp_server", Server, "server")
        self._limits: dict[UUID, RateLimiter] = {}
        self._seen: dict[
            UUID, tuple[float, int]
        ] = {}  # when its tools were compared, and for which version

    def _client(self, data: ServerInput) -> McpClient:
        headers = {}
        if data.credential:
            value = self.credentials.value(data.credential)
            if not value:
                raise McpError("The credential for this server does not exist.", "denied")
            headers["Authorization"] = f"Bearer {value}"
        return McpClient(data.url, headers, timeout=data.timeout_seconds, transport=self.transport)

    # --- administration -------------------------------------------------------------------------

    def save(
        self,
        name: str,
        data: ServerInput,
        actor: str,
        record_id: UUID | None = None,
        version: int = 0,
    ) -> Record[Server]:
        """A change takes the approval back."""
        made = Server(**data.model_dump(), added_by=actor)
        if record_id is None:
            return self.store.create(name, made, actor, status="draft")
        self._seen.pop(record_id, None)
        return self.store.update(record_id, name, made, actor, version, status="draft")

    def inspect(self, record_id: UUID) -> dict[str, Any]:
        """What the server says about itself. Nothing about us is sent, except that OriSOC asks."""
        record = self.store.get(record_id)
        with self._client(record.data) as client:
            tools = client.tools()
            return {"identity": client.server, "protocol": client.version, "tools": [
                {"name": clean(t["name"], 128), "description": clean(t.get("description"), 1000), "input": t.get("inputSchema"), "annotations": t.get("annotations"), "sha256": fingerprint(t),
                 "is_pinned": t["name"] == record.data.tool and fingerprint(t) == record.data.sha256} for t in tools]}  # fmt: skip

    def approve(self, record_id: UUID, sha256: str, actor: str, *, is_same: bool) -> Record[Server]:
        """A second person approves exactly the tool that was shown."""
        record = self.store.get(record_id)
        if is_same or actor == record.data.added_by:
            raise ForbiddenError("Somebody who did not set up this server has to approve it.")
        if not record.data.tool:
            raise ConflictError("Choose the tool for lookups first.")
        with self._client(record.data) as client:
            tool = next((t for t in client.tools() if t["name"] == record.data.tool), None)
            identity = client.server
        if tool is None:
            raise ConflictError("The server has no tool with this name.")
        if fingerprint(tool) != sha256:
            raise ConflictError("The tool is not the one that you were shown. Look at it again.")
        if (tool.get("annotations") or {}).get("readOnlyHint") is False or (
            tool.get("annotations") or {}
        ).get("destructiveHint") is True:
            raise ConflictError(
                "The server says that this tool changes something. Only tools that read can be used."
            )
        known = (tool.get("inputSchema") or {}).get("properties") or {}
        for argument in filter(None, (record.data.argument, record.data.type_argument)):
            if argument not in known:
                raise ConflictError(f"The tool has no argument named {argument}.")
        if missing := sorted(
            set((tool.get("inputSchema") or {}).get("required") or [])
            - {record.data.argument, record.data.type_argument}
        ):
            raise ConflictError(
                f"The tool also wants {', '.join(missing)}, which OriSOC does not send."
            )
        data = record.data.model_copy(update={"definition": tool, "sha256": sha256, "identity": identity, "approved_by": actor,
                                              "approved_until": record.data.approved_until or datetime.now(UTC) + timedelta(days=365)})  # fmt: skip
        return self.store.update(
            record_id, record.name, data, actor, status="active", change="approved"
        )

    def revoke(self, record_id: UUID, actor: str) -> Record[Server]:
        record = self.store.get(record_id)
        return self.store.update(
            record_id, record.name, record.data, actor, status="off", change="revoked"
        )

    def calls(self, limit: int = 200) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.pg.all(
                "SELECT ts, direction, server, tool, state, actor, duration_ms, problem FROM mcp_calls ORDER BY id DESC LIMIT %s",
                [limit],
            )
        ]

    def note(
        self,
        direction: Literal["in", "out"],
        server: str,
        tool: str,
        arguments: dict[str, Any],
        state: str,
        actor: str,
        started: float,
        sha256: str = "",
        problem: str = "",
    ) -> None:
        self.pg.run("INSERT INTO mcp_calls (direction, server, tool, arguments, state, actor, duration_ms, sha256, problem) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    [direction, server, tool, Jsonb(arguments), state, actor, round((time.monotonic() - started) * 1000), sha256, problem[:500]])  # fmt: skip

    # --- lookups ----------------------------------------------------------------------------------

    def providers(self, actor: str) -> list["McpProvider"]:
        now = datetime.now(UTC)
        return [
            McpProvider(self, r, actor)
            for r in self.store.all("active")
            if not r.data.approved_until or r.data.approved_until > now
        ]

    def lookup(
        self, record: Record[Server], kind: IndicatorType, value: str, actor: str
    ) -> IntelResult:
        data, started = record.data, time.monotonic()
        if kind not in data.kinds:
            raise IntelError(f"{record.name} gets no values of the kind {kind}.", "denied")
        if kind == "url":
            # A query can hold names, tokens and numbers of customers.
            parts = urlsplit(value)
            value = urlunsplit(
                (
                    parts.scheme,
                    parts.hostname or "",
                    parts.path if not parts.username else "",
                    "",
                    "",
                )
            )
        arguments = {
            data.argument: value,
            **({data.type_argument: kind} if data.type_argument else {}),
        }
        try:
            self._limits.setdefault(record.id, RateLimiter(data.per_minute, data.per_day)).take()
            with self._client(data) as client:
                self._compare(record, client)
                answer = client.call(data.tool, arguments)
            result = read_answer(answer, record, kind, value)
        except (McpError, IntelError) as exc:
            state = getattr(exc, "state", "unavailable")
            self.note(
                "out",
                record.name,
                data.tool,
                arguments,
                state,
                actor,
                started,
                problem=str(getattr(exc, "message", exc)),
            )
            raise IntelError(f"{record.name}: {getattr(exc, 'message', exc)}", state) from exc
        self.note(
            "out",
            record.name,
            data.tool,
            arguments,
            "no_record" if result.verdict == "unknown" else "found",
            actor,
            started,
            fingerprint(answer),
        )
        return result

    def _compare(self, record: Record[Server], client: McpClient) -> None:
        """Looks whether the server is still the one that was approved."""
        at, version = self._seen.get(record.id, (0.0, -1))
        if (
            time.monotonic() - at < LOOK_AGAIN
            and version == record.version
            and client.server.get("name") == record.data.identity.get("name")
        ):
            return
        tool = next((t for t in client.tools() if t["name"] == record.data.tool), None)
        if (
            client.server.get("name") != record.data.identity.get("name")
            or tool is None
            or fingerprint(tool) != record.data.sha256
        ):
            self.store.update(
                record.id,
                record.name,
                record.data,
                "platform",
                status="changed",
                change="the server changed",
            )
            raise McpError(
                "The server or its tool is not the one that was approved. It is off until somebody approves it again.",
                "denied",
            )
        self._seen[record.id] = (time.monotonic(), record.version)


def read_answer(
    answer: dict[str, Any], record: Record[Server], kind: IndicatorType, value: str
) -> IntelResult:
    """Takes a few known words out of an answer, each with its own limits, and leaves the rest."""
    import json

    if answer.get("isError"):
        raise McpError("The tool reported an error.")
    found = answer.get("structuredContent")
    if not isinstance(found, dict):
        texts = [
            c.get("text", "")
            for c in answer.get("content") or []
            if isinstance(c, dict) and c.get("type") == "text"
        ]
        try:
            found = json.loads(texts[0]) if texts else None
        except ValueError:
            found = None
    if not isinstance(found, dict) or not ({"verdict", "score", "state"} & set(found)):
        raise McpError("The answer does not have the form that was expected.")
    verdict = VERDICTS.get(str(found.get("verdict", "")).lower(), "unknown")
    score = found.get("score", found.get("confidence", 0))
    score = (
        max(0, min(100, int(score)))
        if isinstance(score, int | float) and not isinstance(score, bool)
        else 0
    )
    link = clean(found.get("link") or found.get("url"), 500)
    labels = found.get("labels") or found.get("tags") or []
    return IntelResult(
        provider=f"mcp:{record.name}", type=kind, value=value, verdict=verdict, score=score, summary=clean(found.get("summary") or found.get("description")),
        details={"labels": [clean(x, 80) for x in labels[:20]] if isinstance(labels, list) else [], "license": record.data.marking, "server": record.data.identity,
                 "markings": [clean(x, 40) for x in found.get("markings", [])[:5]] if isinstance(found.get("markings"), list) else []},
        link=link if link.startswith("https://") else "", looked_up=datetime.now(UTC))  # fmt: skip


class McpProvider:
    """One approved server, as the threat intelligence of OriSOC sees it."""

    def __init__(self, servers: McpServers, record: Record[Server], actor: str) -> None:
        self.servers, self.record, self.actor = servers, record, actor
        self.name, self.title = f"mcp:{record.name}", f"{record.name} (MCP)"

    def lookup(self, kind: IndicatorType, value: str) -> IntelResult:
        return self.servers.lookup(self.record, kind, value, self.actor)


Providers = Callable[[], list[Any]]
