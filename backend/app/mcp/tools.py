"""The tools of OriSOC for other programs. All of them read, with the rights of the account."""

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import AppError, BadRequestError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.mcp.servers import McpServers
from app.services.store import Store
from app.services.users import Permission
from app.siem.intel_states import describe, sightings


class ServerSettings(BaseModel):
    """Off until an administrator turns it on, and then for the named accounts and tools only."""

    model_config = ConfigDict(extra="forbid")
    is_enabled: bool = False
    clients: list[str] = Field(
        default_factory=list, max_length=200
    )  # addresses, or "token:<name>". Empty: nobody
    tools: list[str] = Field(default_factory=list, max_length=50)  # empty: all
    per_minute: int = Field(default=60, ge=1, le=6000)


def settings_of(pg: Postgres) -> Store[ServerSettings]:
    return Store(pg, "mcp_settings", ServerSettings, "setting")


def _tool(
    name: str, title: str, text: str, properties: dict[str, Any], required: list[str]
) -> dict[str, Any]:
    return {"name": name, "title": title, "description": text, "inputSchema": {"type": "object", "properties": properties, "required": required, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}}  # fmt: skip


_VALUE = {
    "value": {
        "type": "string",
        "minLength": 3,
        "maxLength": 2000,
        "description": "An IP address, a domain, a file hash or a URL",
    }
}
DEFINITIONS: dict[str, tuple[tuple[Permission, ...], dict[str, Any]]] = {
    "lookup_indicator": (("intel:read",), _tool("lookup_indicator", "Look up an indicator", "What OriSOC knows about one value, with the state of every source: found, no_record, stale, denied, quota, unavailable or not_sent. "
                         "Only answers that OriSOC has already. Nothing is sent to an outside service.", _VALUE, ["value"])),
    "related_reports": (("intel:read",), _tool("related_reports", "Reports about an indicator", "Labels and references that the sources give for a value. OriSOC does not say who is behind an attack.", _VALUE, ["value"])),
    "sighting_history": (("intel:read", "logs:read"), _tool("sighting_history", "When a value was seen", "Events per day in the logs of this organization, without their text.",
                         {**_VALUE, "days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 30}}, ["value"])),
    "enrichment_status": (("intel:read",), _tool("enrichment_status", "State of the sources", "Which sources of threat intelligence are set up, and when they were last read.", {}, [])),
    "evidence_references": (("cases:read",), _tool("evidence_references", "Evidence of a case", "Title, kind, time and SHA-256 of the evidence of one case. Never its content.",
                            {"case": {"type": "string", "minLength": 1, "maxLength": 40, "description": "The number or the id of the case"}}, ["case"])),
}  # fmt: skip


def _check(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """The arguments against the schema of the tool, which is small enough to do it here."""
    schema = DEFINITIONS[name][1]["inputSchema"]
    if unknown := sorted(set(arguments) - set(schema["properties"])):
        raise BadRequestError(f"There is no argument named {unknown[0][:40]}.")
    found = {}
    for key, rule in schema["properties"].items():
        value = arguments.get(key, rule.get("default"))
        if value is None:
            if key in schema["required"]:
                raise BadRequestError(f"{key} is missing.")
            continue
        if rule["type"] == "string" and not (
            isinstance(value, str) and rule["minLength"] <= len(value) <= rule["maxLength"]
        ):
            raise BadRequestError(
                f"{key} has to be a text of {rule['minLength']} to {rule['maxLength']} characters."
            )
        if rule["type"] == "integer" and not (
            isinstance(value, int)
            and not isinstance(value, bool)
            and rule["minimum"] <= value <= rule["maximum"]
        ):
            raise BadRequestError(
                f"{key} has to be a number from {rule['minimum']} to {rule['maximum']}."
            )
        found[key] = value
    return found


def _lookup(s: Any, a: dict[str, Any]) -> dict[str, Any]:
    return describe(s.intel, a["value"], ask=False)


def _reports(s: Any, a: dict[str, Any]) -> dict[str, Any]:
    found = describe(s.intel, a["value"], ask=False)
    rows = [
        {
            k: x[k]
            for k in ("source", "state", "labels", "markings", "license", "link", "retrieved_at")
        }
        for x in found["sources"]
        if x["labels"] or x["link"]
    ]
    return {"value": found["value"], "state": "found" if rows else "no_record", "reports": rows}


def _status(s: Any, a: dict[str, Any]) -> dict[str, Any]:
    last = s.intel.last_sync()
    return {"state": "found", "sources": [{"source": p.title, "is_bridge": not p.name.startswith("mcp:")} for p in [*s.intel.providers, *s.intel.approved()]],
            "last_synchronization": last[0] if last else None, "cache_hours": s.intel.settings.intel_cache_hours,
            "note": "VirusTotal and OpenCTI are asked through their own interfaces, which OriSOC wraps. They are not MCP servers."}  # fmt: skip


def _evidence(s: Any, a: dict[str, Any]) -> dict[str, Any]:
    text = a["case"].strip().lstrip("#")
    if text.isdigit():
        row = s.pg.one("SELECT id, number, title FROM cases WHERE number = %s", [int(text)])
    elif re.fullmatch(r"[0-9a-fA-F-]{36}", text):
        row = s.pg.one("SELECT id, number, title FROM cases WHERE id = %s", [UUID(text)])
    else:
        raise BadRequestError("Give the number or the id of the case.")
    if row is None:
        return {"state": "no_record", "note": "There is no such case, or you may not see it."}
    rows = s.pg.all(
        "SELECT id, title, kind, happened_at, added_at, sha256 FROM case_evidence WHERE case_id = %s ORDER BY added_at",
        [row["id"]],
    )
    return {
        "state": "found" if rows else "no_record",
        "case": row["number"],
        "evidence": [dict(r) for r in rows],
    }


WORK: dict[str, Callable[[Any, dict[str, Any]], dict[str, Any]]] = {
    "lookup_indicator": _lookup, "related_reports": _reports, "enrichment_status": _status, "evidence_references": _evidence,
    "sighting_history": lambda s, a: sightings(s.intel, a["value"], a["days"]),
}  # fmt: skip


def tools_for(
    services: Any,
    settings: ServerSettings,
    servers: McpServers,
    permissions: frozenset[Permission],
    actor: str,
) -> dict[str, tuple[dict[str, Any], Any]]:
    """The tools that this account may use. Others are not even named."""

    def bind(name: str) -> Any:
        def run(arguments: dict[str, Any]) -> dict[str, Any]:
            started, state, problem = time.monotonic(), "unavailable", ""
            try:
                found = WORK[name](services, _check(name, arguments))
                state = str(found.get("state", "found"))
                return {**found, "answered_at": datetime.now(UTC)}
            except BadRequestError as exc:
                state, problem = "refused", exc.message
                return {"state": "refused", "note": exc.message, "is_error": True}
            except (ForbiddenError, NotFoundError) as exc:
                state, problem = "denied", exc.message
                return {"state": "denied", "note": exc.message, "is_error": True}
            except AppError as exc:
                problem = exc.message
                return {
                    "state": "unavailable",
                    "note": "OriSOC could not read this now.",
                    "is_error": True,
                }
            finally:
                servers.note(
                    "in",
                    "orisoc",
                    name,
                    {k: str(v)[:200] for k, v in arguments.items()},
                    state,
                    actor,
                    started,
                    problem=problem,
                )

        return run

    return {
        name: (definition, bind(name))
        for name, (needs, definition) in DEFINITIONS.items()
        if set(needs) <= permissions and (not settings.tools or name in settings.tools)
    }
