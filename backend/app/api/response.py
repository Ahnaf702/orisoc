import hmac
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.api.deps import Context, ServicesDep, require
from app.core.errors import AppError, NotFoundError
from app.siem.response import Action, ActionInput, AuditStep, Chain, blocklist_token

router = APIRouter(tags=["response"])
Reader = Annotated[Context, Depends(require("response:read"))]
Requester = Annotated[Context, Depends(require("response:request"))]
Approver = Annotated[Context, Depends(require("response:approve"))]


class Decision(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=2000)


class Reason(BaseModel):
    reason: str = Field(min_length=5, max_length=2000)


def _note(context: Context, action: Action, text: str) -> None:
    if action.case_id:
        context.services.cases.record(
            action.case_id, "response", context.user.email, text,
            {"action_id": str(action.id), "mode": action.mode, "status": action.status},
        )  # fmt: skip


@router.get("/response/catalog")
def catalog(context: Reader) -> dict[str, Any]:
    """Which actions exist, and which of them can really be carried out here."""
    return context.services.response.catalog()


@router.get("/response/actions")
def list_actions(
    context: Reader, status: Annotated[str, Query(max_length=20)] = ""
) -> list[Action]:
    return context.services.response.recent(status)


@router.post("/response/actions", status_code=201)
def request_action(context: Requester, data: ActionInput) -> Action:
    if data.case_id:
        context.services.cases.get(data.case_id)
    action = context.services.response.request(data, context.user.email)
    context.audit("response.request", resource=action.target, action_id=str(action.id),
                  kind=action.kind, mode=action.mode, status=action.status)  # fmt: skip
    _note(context, action, f"{action.title} ({action.target}): {action.status}, {action.mode}")
    return action


@router.get("/response/actions/{action_id}")
def get_action(context: Reader, action_id: UUID) -> dict[str, Any]:
    response = context.services.response
    steps: list[AuditStep] = response.steps(action_id)
    return {"action": response.get(action_id), "steps": steps}


@router.post("/response/actions/{action_id}/decision")
def decide(context: Approver, action_id: UUID, data: Decision) -> Action:
    try:
        action = context.services.response.decide(
            action_id, data.approve, context.user.email, data.note
        )
    except AppError as exc:
        context.audit("response.decide", resource=str(action_id), outcome="denied",
                      approve=data.approve, reason=exc.message)  # fmt: skip
        raise
    context.audit("response.decide", resource=action.target, action_id=str(action_id),
                  approve=data.approve, status=action.status)  # fmt: skip
    verdict = "approved" if data.approve else "rejected"
    _note(context, action, f"{action.title} ({action.target}): {verdict}, {action.status}")
    return action


@router.post("/response/actions/{action_id}/undo", status_code=201)
def undo(context: Requester, action_id: UUID, data: Reason) -> Action:
    action = context.services.response.undo(action_id, data.reason, context.user.email)
    context.audit("response.undo", resource=action.target, action_id=str(action_id),
                  by_action=str(action.id), status=action.status)  # fmt: skip
    _note(context, action, f"{action.title} ({action.target}): {action.status}, {action.mode}")
    return action


@router.get("/response/audit")
def verify_audit(context: Annotated[Context, Depends(require("audit:read"))]) -> Chain:
    """Check that nobody changed the records of response actions."""
    return context.services.response.verify()


@router.get("/response/blocklists")
def blocklist_addresses(context: Approver) -> dict[str, Any]:
    """The addresses that a firewall or proxy downloads. They contain a secret."""
    settings = context.services.settings
    token = blocklist_token(settings.jwt_secret.get_secret_value(), context.tenant)
    base = f"{settings.public_url.rstrip('/')}/api/v1/blocklists"
    return {
        kind: {"url": f"{base}/{context.tenant}/{token}/{kind}.txt",
               "entries": context.services.response.blocklist(kind)}
        for kind in ("ip", "domain", "url", "hash")
    }  # fmt: skip


@router.get("/blocklists/{tenant}/{token}/{kind}.txt", response_class=PlainTextResponse)
def blocklist(
    control: ServicesDep, tenant: str, token: str, kind: Literal["ip", "domain", "url", "hash"]
) -> str:
    """One entry per line, as firewalls read external block lists."""
    expected = blocklist_token(control.settings.jwt_secret.get_secret_value(), tenant)
    if not hmac.compare_digest(token.encode(), expected.encode()):
        raise NotFoundError("This list does not exist.")
    entries = control.platform.services(tenant).response.blocklist(kind)
    return "".join(f"{entry}\n" for entry in entries)
