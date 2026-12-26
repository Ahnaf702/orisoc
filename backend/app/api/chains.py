"""Attack chains: alerts that belong together, in the order of the attack."""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict

from app.api.deps import Context, require
from app.siem.alerts import Alert
from app.siem.cases import Case, CaseInput
from app.siem.chains import Chain

router = APIRouter(prefix="/chains", tags=["attack chains"])
Reader = Annotated[Context, Depends(require("alerts:read"))]


class ChainDetail(BaseModel):
    chain: Chain
    alerts: list[Alert]
    case: Case | None


@router.get("")
def list_chains(
    context: Reader, status: Annotated[Literal["", "open", "closed"], Query()] = ""
) -> list[Chain]:
    return context.services.chains.all(status)


@router.get("/by-alert/{alert_id}")
def chain_of_alert(context: Reader, alert_id: UUID) -> Chain | None:
    return context.services.chains.of_alert(alert_id)


@router.get("/{chain_id}")
def get_chain(context: Reader, chain_id: UUID) -> ChainDetail:
    chain = context.services.chains.get(chain_id)
    case = None
    if chain.case_id and "cases:read" in context.permissions:
        case = context.services.cases.get(chain.case_id)
    return ChainDetail(chain=chain, alerts=context.services.chains.members(chain), case=case)


class ChainChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "closed"]


@router.patch("/{chain_id}")
def change_chain(
    context: Annotated[Context, Depends(require("alerts:write"))], chain_id: UUID, data: ChainChange
) -> Chain:
    """A closed chain stays closed: its alerts do not become a new one."""
    chain = context.services.chains.set_status(chain_id, data.status)
    context.audit("chain.update", resource=chain.title, status=data.status)
    return chain


@router.post("/{chain_id}/case", status_code=201)
def case_from_chain(
    context: Annotated[Context, Depends(require("cases:write"))], chain_id: UUID
) -> dict[str, Any]:
    """Opens a case with the alerts of the chain that are in no case yet."""
    s = context.services
    chain = s.chains.get(chain_id)
    ids = [*chain.alert_ids, *([chain.alert_id] if chain.alert_id else [])]
    free = [i for i in ids if s.cases.for_alert(i) is None]
    case = s.cases.create(
        CaseInput(title=chain.title[:150], alert_ids=free[:100]), context.user.email
    )
    s.chains.set_case(chain_id, case.id)
    context.audit("case.create", resource=f"#{case.number}", from_chain=str(chain_id))
    return {"case": case, "left_out": len(ids) - len(free)}
