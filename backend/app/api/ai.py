"""Governance of language models: which ones, what they may see, and what they got."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.ai.controls import ApprovalInput
from app.ai.gateway import AiPolicy, AiPolicyInput, LogEntry, ProviderInfo, ProviderInput
from app.api.deps import Context, require
from app.core.errors import ForbiddenError

router = APIRouter(prefix="/ai", tags=["AI settings"])
Manager = Annotated[Context, Depends(require("ai:manage"))]

Approver = Annotated[Context, Depends(require("ai:manage", proof=True))]


def _may_connect(context: Context) -> None:
    """A provider is an address that this server connects to, as with inputs."""
    if "tenants:manage" not in context.permissions:
        raise ForbiddenError("Only an administrator of the platform can change providers.")


class LogPage(BaseModel):
    entries: list[LogEntry]
    total: int
    page: int
    page_size: int


@router.get("/providers")
def list_providers(context: Manager) -> list[ProviderInfo]:
    """In the order in which they are asked. One without an id is from the server settings."""
    return context.services.ai.providers()


@router.post("/providers", status_code=201)
def add_provider(context: Manager, data: ProviderInput) -> ProviderInfo:
    _may_connect(context)
    created = context.services.ai.save_provider(data, context.user.email)
    context.audit("ai.provider_add", resource=data.name, **_shown(data))
    return created


@router.put("/providers/{provider_id}")
def change_provider(context: Manager, provider_id: UUID, data: ProviderInput) -> ProviderInfo:
    _may_connect(context)
    changed = context.services.ai.save_provider(data, context.user.email, provider_id)
    context.audit("ai.provider_change", resource=data.name, **_shown(data))
    return changed


@router.delete("/providers/{provider_id}", status_code=204)
def delete_provider(context: Manager, provider_id: UUID) -> None:
    _may_connect(context)
    name = context.services.ai.delete_provider(provider_id)
    context.audit("ai.provider_delete", resource=name)


@router.post("/providers/test")
def try_provider(context: Manager, id: UUID | None = None) -> dict[str, Any]:
    """Asks a provider one short question without any data."""
    _may_connect(context)
    result = context.services.ai.test(id, context.user.email)
    context.audit("ai.provider_test", resource=str(id or "server settings"),
                  outcome="success" if result["ok"] else "failure")  # fmt: skip
    return result


@router.post("/providers/{provider_id}/approve")
def approve_provider(context: Approver, provider_id: UUID, data: ApprovalInput) -> ProviderInfo:
    """Allows a hosted model for some purposes and one kind of data, until a day."""
    found = context.services.ai.approve(provider_id, data, context.user.email)
    context.audit("ai.provider_approve", resource=found.name, data_class=data.data_class,
                  purposes=",".join(data.purposes), until=data.until.isoformat(),
                  training=data.terms.training, reference=data.terms.reference)  # fmt: skip
    return found


@router.post("/providers/{provider_id}/revoke", status_code=204)
def revoke_provider(context: Manager, provider_id: UUID) -> None:
    context.audit("ai.provider_revoke", resource=context.services.ai.revoke(provider_id))


def _shown(data: ProviderInput) -> dict[str, Any]:
    return data.model_dump(include={"kind", "base_url", "model", "is_local", "priority",
                                    "is_enabled"})  # fmt: skip


@router.get("/policy")
def read_policy(context: Manager) -> AiPolicy:
    return context.services.ai.policy()


@router.put("/policy")
def change_policy(context: Manager, data: AiPolicyInput) -> AiPolicy:
    before = context.services.ai.policy().model_dump()
    policy = context.services.ai.save_policy(data, context.user.email)
    changed = {k: v for k, v in data.model_dump().items() if before.get(k) != v}
    context.audit("ai.policy_change", resource="policy", **changed)
    return policy


@router.get("/log")
def read_log(
    context: Manager, page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    purpose: Annotated[str, Query(max_length=100)] = "",
    actor: Annotated[str, Query(max_length=254)] = "",
) -> LogPage:  # fmt: skip
    """Every request to a language model. The texts are in the single entry."""
    entries, total = context.services.ai.log(
        page=page, page_size=page_size, purpose=purpose, actor=actor
    )
    return LogPage(entries=entries, total=total, page=page, page_size=page_size)


@router.get("/log/{entry_id}")
def read_log_entry(context: Manager, entry_id: int) -> LogEntry:
    """What was sent and what came back, exactly as it left the platform."""
    entry = context.services.ai.log_entry(entry_id)
    context.audit("ai.log_read", resource=str(entry_id), actor=entry.actor)
    return entry


@router.get("/usage")
def read_usage(context: Manager) -> dict[str, Any]:
    return context.services.ai.usage()
