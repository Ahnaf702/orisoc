"""Changes of detection rules that wait for a second person."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.siem.proposals import ImportResult, Proposal, ProposalInput

router = APIRouter(prefix="/detection-proposals", tags=["detections"])
Reader = Annotated[Context, Depends(require("detections:read"))]
Writer = Annotated[Context, Depends(require("detections:write"))]
Approver = Annotated[Context, Depends(require("detections:write", proof=True))]


class SigmaFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=200_000)
    file_name: str = Field(default="", max_length=200)
    dry_run: bool = True


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=2000)
    # Needed when the rule would miss alerts that people confirmed as real.
    accept_lost: bool = False


class Reason(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(min_length=3, max_length=2000)


@router.get("")
def list_proposals(
    context: Reader, status: Annotated[str, Query(pattern="^[a-z_]*$", max_length=20)] = ""
) -> list[Proposal]:
    return context.services.proposals.all(status)


@router.post("", status_code=201)
def propose(context: Writer, data: ProposalInput) -> Proposal:
    """Compares the change with the rule of today on the last week, and changes nothing."""
    made = context.services.proposals.create(data, context.user.email)
    context.audit("proposal.create", resource=made.title, id=str(made.id), reason=made.reason)
    return made


@router.post("/compare")
def compare(
    context: Reader, data: ProposalInput, hours: Annotated[int, Query(ge=1, le=720)] = 168
) -> dict[str, Any]:
    """The same comparison without a proposal."""
    rule = context.services.rules.get(data.rule_id) if data.rule_id else None
    return context.services.proposals.compare(rule, data.proposed, hours, data.rule_id)


@router.post("/sigma")
def import_sigma(context: Writer, data: SigmaFile) -> list[ImportResult]:
    """With `dry_run`, the default, it only shows what it would do."""
    found = context.services.proposals.import_sigma(
        data.text, data.file_name, context.user.email, dry_run=data.dry_run
    )
    if not data.dry_run:
        context.audit("proposal.import", resource=data.file_name or "Sigma",
                      results={r.source_id or r.title: r.result for r in found})  # fmt: skip
    return found


@router.post("/suggest")
def suggest(context: Writer) -> list[Proposal]:
    """Looks for exceptions in alerts that were closed as false positives. It only proposes."""
    made = context.services.proposals.suggest()
    context.audit("proposal.suggest", resource="rules", made=[p.title for p in made])
    return made


@router.get("/{proposal_id}")
def read_proposal(context: Reader, proposal_id: UUID) -> Proposal:
    return context.services.proposals.get(proposal_id)


@router.post("/{proposal_id}/compare")
def compare_again(
    context: Writer, proposal_id: UUID, hours: Annotated[int, Query(ge=1, le=720)] = 168
) -> Proposal:
    return context.services.proposals.again(proposal_id, hours)


@router.post("/{proposal_id}/trial")
def start_trial(
    context: Approver, proposal_id: UUID, days: Annotated[int, Query(ge=1, le=30)] = 7
) -> Proposal:
    """The rule runs, but its matches are only listed in the proposal."""
    found = context.services.proposals.trial(proposal_id, days, context.user.email)
    context.audit("proposal.trial", resource=found.title, id=str(found.id), days=days)
    return found


@router.post("/{proposal_id}/approve")
def approve(context: Approver, proposal_id: UUID, data: Decision) -> Proposal:
    """Needs another person than the author. Only this changes the rule."""
    found = context.services.proposals.approve(
        proposal_id, context.user.email, data.note, accept_lost=data.accept_lost
    )
    context.audit("proposal.approve", resource=found.title, id=str(found.id), note=data.note,
                  accept_lost=data.accept_lost, rule=found.proposed)  # fmt: skip
    return found


@router.post("/{proposal_id}/reject")
def reject(context: Writer, proposal_id: UUID, data: Reason) -> Proposal:
    found = context.services.proposals.reject(proposal_id, context.user.email, data.note)
    context.audit("proposal.reject", resource=found.title, id=str(found.id), note=data.note)
    return found


@router.post("/{proposal_id}/roll-back")
def roll_back(context: Approver, proposal_id: UUID, data: Reason) -> Proposal:
    """Puts the rule back to what it was before the approval."""
    found = context.services.proposals.roll_back(proposal_id, context.user.email, data.note)
    context.audit("proposal.roll_back", resource=found.title, id=str(found.id), note=data.note)
    return found
