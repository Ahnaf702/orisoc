"""MCP: OriSOC as a read-only server, and the approved servers that it asks."""

import json
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app import __version__
from app.api.deps import Context, require
from app.core.errors import ForbiddenError, PayloadTooLargeError, RateLimitedError
from app.mcp.protocol import VERSIONS, answer_to
from app.mcp.servers import McpServers, Server, ServerInput
from app.mcp.tools import DEFINITIONS, ServerSettings, settings_of, tools_for
from app.services.store import Record, RecordName
from app.siem.intel_states import describe, sightings

router = APIRouter(tags=["mcp"])
User = Annotated[Context, Depends(require("mcp:use"))]
Admin = Annotated[Context, Depends(require("users:manage"))]
Change = Annotated[Context, Depends(require("users:manage", proof=True))]
Reader = Annotated[Context, Depends(require("intel:read"))]


def _servers(context: Context) -> McpServers:
    return context.services.mcp


def _settings(context: Context) -> ServerSettings:
    found = settings_of(context.services.pg).named("server")
    return found.data if found else ServerSettings()


@router.post("/mcp", response_model=None)
async def server(context: User, request: Request) -> Response:
    """The server itself. Each question stands alone: there is no session that somebody could take over."""
    settings = await run_in_threadpool(_settings, context)
    email = context.user.email.lower()
    if not settings.is_enabled or email not in [c.lower() for c in settings.clients]:
        context.audit("mcp.refused", resource="server", outcome="denied")
        raise ForbiddenError("The MCP server is off, or this account is not one of its clients.")
    if request.headers.get("origin") and request.headers.get("sec-fetch-site") not in (
        None,
        "same-origin",
    ):
        raise ForbiddenError("A page of another site may not ask.")
    version = request.headers.get("mcp-protocol-version", "")
    if version and version not in VERSIONS:
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": f"Versions that OriSOC speaks: {', '.join(VERSIONS)}",
                },
            },
            status_code=400,
        )
    body = await request.body()
    if len(body) > 100_000:
        raise PayloadTooLargeError("The question is too large.")
    count = await run_in_threadpool(
        context.services.pg.one,
        "SELECT count(*) AS n FROM mcp_calls WHERE direction = 'in' AND actor = %s AND ts > now() - interval '1 minute'",
        [email],
    )
    if count and count["n"] >= settings.per_minute:
        raise RateLimitedError("Too many questions in this minute.")
    try:
        message = json.loads(body)
    except ValueError:
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "This is not JSON."},
            },
            status_code=400,
        )
    tools = tools_for(context.services, settings, _servers(context), context.permissions, email)
    answer = await run_in_threadpool(answer_to, message, tools, __version__)
    return (
        Response(status_code=202)
        if answer is None
        else JSONResponse(answer, headers={"Cache-Control": "no-store"})
    )


@router.get("/mcp/status")
def status(context: Reader) -> dict[str, Any]:
    settings = _settings(context)
    return {"protocol_versions": VERSIONS, "transport": "Streamable HTTP, answers as JSON, without sessions", "authentication": "Bearer token of an account with the right mcp:use",
            "is_enabled": settings.is_enabled, "settings": settings if "users:manage" in context.permissions else None,
            "tools": [{"name": n, "title": d["title"], "description": d["description"], "needs": needs} for n, (needs, d) in DEFINITIONS.items()],
            "servers": _servers(context).store.all(), "calls": _servers(context).calls() if "audit:read" in context.permissions else []}  # fmt: skip


@router.put("/mcp/settings")
def save_settings(context: Change, data: ServerSettings) -> ServerSettings:
    store = settings_of(context.services.pg)
    before = store.named("server")
    made = (
        store.update(before.id, "server", data, context.user.email)
        if before
        else store.create("server", data, context.user.email)
    )
    context.audit(
        "mcp.settings",
        resource="server",
        is_enabled=data.is_enabled,
        clients=data.clients,
        tools=data.tools,
    )
    return made.data


class NamedServer(ServerInput):
    name: RecordName
    version: int = Field(default=0, ge=0)


@router.post("/mcp/servers", status_code=201)
def add_server(context: Change, data: NamedServer) -> Record[Server]:
    made = _servers(context).save(
        data.name, ServerInput(**data.model_dump(exclude={"name", "version"})), context.user.email
    )
    context.audit("mcp.server", resource=data.name, url=data.url)
    return made


@router.put("/mcp/servers/{record_id}")
def change_server(context: Change, record_id: UUID, data: NamedServer) -> Record[Server]:
    made = _servers(context).save(
        data.name,
        ServerInput(**data.model_dump(exclude={"name", "version"})),
        context.user.email,
        record_id,
        data.version,
    )
    context.audit("mcp.server", resource=data.name, url=data.url, version=made.version)
    return made


@router.post("/mcp/servers/{record_id}/inspect")
def inspect_server(context: Change, record_id: UUID) -> dict[str, Any]:
    """Connects and shows what the server offers. No value of this organization is sent."""
    context.audit("mcp.inspect", resource=str(record_id))
    return _servers(context).inspect(record_id)


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


@router.post("/mcp/servers/{record_id}/approve")
def approve_server(context: Change, record_id: UUID, data: Approval) -> Record[Server]:
    record = _servers(context).store.get(record_id)
    made = _servers(context).approve(
        record_id, data.sha256, context.user.email, is_same=context.is_same(record.data.added_by)
    )
    context.audit("mcp.approve", resource=made.name, tool=made.data.tool, sha256=data.sha256)
    return made


@router.post("/mcp/servers/{record_id}/revoke")
def revoke_server(context: Admin, record_id: UUID) -> Record[Server]:
    made = _servers(context).revoke(record_id, context.user.email)
    context.audit("mcp.revoke", resource=made.name)
    return made


@router.delete("/mcp/servers/{record_id}", status_code=204)
def delete_server(context: Change, record_id: UUID) -> None:
    context.audit(
        "mcp.server_delete", resource=_servers(context).store.delete(record_id, context.user.email)
    )


# --- what is known about a value -------------------------------------------------------------------


class Value(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    value: str = Field(min_length=3, max_length=2000)
    ask: bool = True
    days: int = Field(default=30, ge=1, le=365)


@router.post("/intel/describe")
def describe_value(context: Reader, data: Value) -> dict[str, Any]:
    """Every source with its own state, and when the value stood in the logs."""
    found = describe(context.services.intel, data.value, ask=data.ask)
    context.audit("intel.lookup", resource=data.value[:200], asked=data.ask)
    seen = (
        sightings(context.services.intel, data.value, data.days)
        if "logs:read" in context.permissions
        else {"state": "denied", "note": "You need the right logs:read to see this."}
    )
    return {**found, "sightings": seen}
