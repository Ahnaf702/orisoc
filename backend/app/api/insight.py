"""Notebooks, dashboards about security, shared indicators, usage and the people of the provider."""

from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query
from pydantic import BaseModel, Field

from app.api.deps import Context, ServicesDep, require
from app.core.errors import ForbiddenError
from app.services.semantic import TimeRange
from app.services.store import Change, Record, RecordName
from app.siem.boards import Board, JoinInput, Notebook, Panel
from app.siem.sharing import Marking, SharedInput
from app.siem.usage import GrantInput, OversightPolicy, check_month

router = APIRouter(tags=["insight"])
Reader = Annotated[Context, Depends(require("logs:read"))]
Sharer = Annotated[Context, Depends(require("intel:write"))]
IntelReader = Annotated[Context, Depends(require("intel:read"))]
Admin = Annotated[Context, Depends(require("users:manage", proof=True))]
Reports = Annotated[Context, Depends(require("reports:read"))]


# --- dashboards ----------------------------------------------------------------------------------


class BoardInput(Board):
    name: RecordName
    version: int = Field(default=0, ge=0)


def _board(data: BoardInput) -> Board:
    return Board(**data.model_dump(exclude={"name", "version"}))


@router.get("/boards")
def boards(context: Reader) -> list[Record[Board]]:
    return context.services.boards.boards.all()


@router.post("/boards", status_code=201)
def create_board(context: Reader, data: BoardInput) -> Record[Board]:
    made = context.services.boards.boards.create(data.name, _board(data), context.user.email)
    context.audit("board.create", resource=data.name)
    return made


@router.put("/boards/{board_id}")
def update_board(context: Reader, board_id: UUID, data: BoardInput) -> Record[Board]:
    made = context.services.boards.boards.update(
        board_id, data.name, _board(data), context.user.email, data.version)  # fmt: skip
    context.audit("board.update", resource=data.name, version=made.version)
    return made


@router.delete("/boards/{board_id}", status_code=204)
def delete_board(context: Reader, board_id: UUID) -> None:
    context.audit(
        "board.delete", resource=context.services.boards.boards.delete(board_id, context.user.email)
    )


@router.get("/boards/{board_id}/history")
def board_history(context: Reader, board_id: UUID) -> list[Change]:
    return context.services.boards.boards.history(board_id)


@router.post("/boards/panel")
def read_panel(context: Reader, data: Panel) -> dict[str, Any]:
    """The figures of one panel, with the rights of the person who looks."""
    return context.services.boards.panel(data)


# --- hunting -------------------------------------------------------------------------------------


class JoinRequest(JoinInput):
    range: TimeRange


@router.post("/hunting/join")
def join(context: Reader, data: JoinRequest) -> dict[str, Any]:
    found = context.services.boards.join(
        JoinInput(**data.model_dump(exclude={"range"})), data.range
    )
    context.audit("hunt.join", resource=data.first_field, first=data.first, second=data.second)
    return found


class NotebookInput(Notebook):
    name: RecordName
    version: int = Field(default=0, ge=0)


def _notebook(data: NotebookInput) -> Notebook:
    return Notebook(**data.model_dump(exclude={"name", "version"}))


@router.get("/notebooks")
def notebooks(context: Reader) -> list[Record[Notebook]]:
    return context.services.boards.notebooks.all()


@router.post("/notebooks", status_code=201)
def create_notebook(context: Reader, data: NotebookInput) -> Record[Notebook]:
    made = context.services.boards.save_notebook(data.name, _notebook(data), context.user.email)
    context.audit("notebook.create", resource=data.name)
    return made


@router.put("/notebooks/{notebook_id}")
def update_notebook(context: Reader, notebook_id: UUID, data: NotebookInput) -> Record[Notebook]:
    return context.services.boards.save_notebook(
        data.name, _notebook(data), context.user.email, notebook_id, data.version)  # fmt: skip


@router.post("/notebooks/{notebook_id}/cells/{index}/run")
def run_cell(context: Reader, notebook_id: UUID, index: int) -> Record[Notebook]:
    made = context.services.boards.run(notebook_id, index, context.user.email)
    context.audit("notebook.run", resource=made.name, cell=index)
    return made


@router.get("/notebooks/{notebook_id}/history")
def notebook_history(context: Reader, notebook_id: UUID) -> list[Change]:
    return context.services.boards.notebooks.history(notebook_id)


# --- sharing -------------------------------------------------------------------------------------


@router.get("/sharing")
def sharing(context: IntelReader) -> dict[str, Any]:
    service = context.services.sharing
    return {"indicators": service.all(), "recipients": [
        {"id": r.id, "name": r.name, "contact": r.data.contact, "highest": r.data.highest,
         "is_enabled": r.data.is_enabled} for r in service.recipients.all()]}  # fmt: skip


class RecipientInput(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{1,59}$")  # a part of the address
    contact: str = Field(min_length=3, max_length=254)
    highest: Marking = "green"


@router.post("/sharing/recipients", status_code=201)
def add_recipient(context: Admin, data: RecipientInput) -> dict[str, str]:
    """The address is shown this one time."""
    token = context.services.sharing.add_recipient(
        data.name, data.contact, data.highest, context.user.email
    )
    context.audit("sharing.recipient", resource=data.name, highest=data.highest)
    base = context.services.settings.public_url.rstrip("/")
    return {"address": f"{base}/api/v1/shared/{context.tenant}/{data.name}", "token": token}


@router.delete("/sharing/recipients/{record_id}", status_code=204)
def delete_recipient(context: Admin, record_id: UUID) -> None:
    name = context.services.sharing.recipients.delete(record_id, context.user.email)
    context.audit("sharing.recipient_delete", resource=name)


@router.post("/sharing/indicators", status_code=201)
def propose_indicator(context: Sharer, data: SharedInput) -> dict[str, Any]:
    made = context.services.sharing.propose(data, context.user.email)
    context.audit(
        "sharing.propose", resource=made["value"], marking=data.marking, recipients=data.recipients
    )
    return made


class Release(BaseModel):
    share: bool


@router.post("/sharing/indicators/{indicator_id}/decision")
def decide_indicator(context: Sharer, indicator_id: UUID, data: Release) -> dict[str, Any]:
    services = context.services
    proposer = services.users.by_email(services.sharing.proposer(indicator_id))
    is_same = bool(proposer and services.access.same_person(proposer.id, context.user.id))
    found = services.sharing.decide(
        indicator_id, context.user.email, share=data.share, is_same=is_same
    )
    context.audit("sharing.decide", resource=found["value"], share=data.share)
    return found


@router.post("/sharing/indicators/{indicator_id}/revoke")
def revoke_indicator(context: Sharer, indicator_id: UUID) -> dict[str, Any]:
    found = context.services.sharing.revoke(indicator_id, context.user.email)
    context.audit("sharing.revoke", resource=found["value"])
    return found


@router.get("/shared/{tenant}/{recipient}")
def shared_feed(
    control: ServicesDep, tenant: str, recipient: str,
    authorization: Annotated[str, Header(max_length=300)] = "",
) -> dict[str, Any]:  # fmt: skip
    """A STIX 2.1 bundle for one recipient: Authorization: Bearer TOKEN."""
    token = authorization.partition(" ")[2] if authorization.lower().startswith("bearer ") else ""
    return control.platform.services(tenant).sharing.feed(recipient, token)


# --- usage and the provider ----------------------------------------------------------------------


@router.get("/usage")
def usage(context: Reports, month: Annotated[str, Query(max_length=7)] = "") -> dict[str, Any]:
    service = context.services.usage
    year, number = check_month(month or f"{datetime.now(UTC):%Y-%m}")
    return {"month": service.month(year, number), "days": service.days()}


@router.get("/usage/forecast")
def usage_forecast(context: Annotated[Context, Depends(require("sources:read"))]) -> dict[str, Any]:
    return context.services.usage.forecast()


@router.get("/portal")
def portal(context: Reports) -> dict[str, Any]:
    """What a customer wants to know at one glance, without names of the team or content of logs."""
    services, now = context.services, datetime.now(UTC)
    cases = services.pg.all(
        "SELECT severity, count(*) AS n FROM cases WHERE status <> 'closed' GROUP BY severity"
    )
    closed = services.pg.one(
        "SELECT count(*) AS n FROM cases WHERE closed_at > now() - interval '30 days'"
    )
    sources = services.sources.all()
    return {
        "open_cases": {r["severity"]: r["n"] for r in cases}, "closed_30_days": closed["n"] if closed else 0,
        "sources": {"all": len(sources), "silent": sum(s.state == "silent" for s in sources)},
        "month": services.usage.month(now.year, now.month),
        "oversight": {"needs_grant": services.usage.needs_grant(), "grants": services.usage.grants()[:20]},
    }  # fmt: skip


@router.put("/oversight/policy", status_code=204)
def save_oversight(context: Admin, data: OversightPolicy) -> None:
    """Only people of this tenant decide whether the provider needs a grant."""
    _own_people(context)
    context.services.usage.set_policy(data, context.user.email)
    context.audit("oversight.policy", resource=context.tenant, needs_grant=data.needs_grant)


@router.post("/oversight/grants", status_code=201)
def grant_oversight(context: Admin, data: GrantInput) -> dict[str, Any]:
    _own_people(context)
    made = context.services.usage.grant(data, context.user.email)
    context.audit("oversight.grant", resource=data.supervisor, hours=data.hours, reason=data.reason)
    return made


@router.post("/oversight/grants/{grant_id}/end", status_code=204)
def end_oversight(context: Admin, grant_id: UUID) -> None:
    context.services.usage.end_grant(grant_id)
    context.audit("oversight.end", resource=str(grant_id))


def _own_people(context: Context) -> None:
    if context.user.tenant != context.tenant:
        raise ForbiddenError("Somebody of this tenant has to decide about that.")
