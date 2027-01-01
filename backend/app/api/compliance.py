"""Obligations, controls, findings, duties to authorities, referrals, audits and the seal of the audit log."""

import io
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.compliance.audits import (
    Audit,
    Declaration,
    ItemResult,
    Paper,
    Plan,
    Replacement,
    RequestInput,
    SampleInput,
)
from app.compliance.duties import Assessment, Draft, Receipt, ReferralDecision, ReferralInput
from app.compliance.findings import FindingInput, FindingUpdate, Retest
from app.compliance.measure import ControlSetting, ExceptionInput, ManualResult, ScopeInput
from app.compliance.obligations import Obligation, ObligationInput, Profile
from app.compliance.packs import programs
from app.compliance.populations import POPULATIONS
from app.compliance.seal import Receiver
from app.core.errors import ForbiddenError, NotFoundError
from app.services.access import engagements
from app.services.store import Change, Record, RecordName

router = APIRouter(tags=["compliance"])
Reader = Annotated[Context, Depends(require("compliance:read"))]
Writer = Annotated[Context, Depends(require("compliance:write"))]
Approver = Annotated[Context, Depends(require("compliance:approve", proof=True))]
CaseReader = Annotated[Context, Depends(require("cases:read"))]
Restricted = Annotated[Context, Depends(require("restricted:read"))]
AuditReader = Annotated[Context, Depends(require("audits:read"))]
AuditWriter = Annotated[Context, Depends(require("audits:write"))]
Evidence = Annotated[Context, Depends(require("audit:evidence"))]
Admin = Annotated[Context, Depends(require("users:manage", proof=True))]
LogReader = Annotated[Context, Depends(require("audit:read"))]


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approve: bool
    version: int = Field(default=0, ge=0)
    note: str = Field(default="", max_length=2000)


class Switch(BaseModel):
    on: bool


# --- obligations ---------------------------------------------------------------------------------


@router.get("/compliance/profile")
def read_profile(context: Reader) -> Profile:
    return context.services.compliance.obligations.profile()


@router.put("/compliance/profile")
def save_profile(context: Writer, data: Profile) -> Profile:
    saved = context.services.compliance.obligations.save_profile(data, context.user.email)
    context.audit("compliance.profile", resource=data.legal_entity, profile=data.model_dump())
    return saved


@router.get("/compliance/instruments")
def instruments(context: Reader) -> list[dict[str, Any]]:
    """Every law, guideline and standard of the packs, and what was decided about it. They are proposals."""
    return context.services.compliance.obligations.catalog()


@router.get("/compliance/obligations")
def obligations(context: Reader) -> list[Record[Obligation]]:
    return context.services.compliance.obligations.store.all()


@router.get("/compliance/obligations/conflicts")
def conflicts(context: Reader) -> list[dict[str, Any]]:
    """Obligations that ask for different numbers. People decide, and nothing is chosen for them."""
    return context.services.compliance.obligations.conflicts()


@router.post("/compliance/obligations", status_code=201)
def propose(
    context: Writer, data: ObligationInput, version: Annotated[int, Query(ge=0)] = 0
) -> Record[Obligation]:
    made = context.services.compliance.obligations.propose(data, context.user.email, version)
    context.audit("compliance.propose", resource=made.name, applies=data.applies, why=data.why)
    return made


@router.post("/compliance/obligations/{record_id}/decision")
def decide_obligation(context: Approver, record_id: UUID, data: Decision) -> Record[Obligation]:
    service = context.services.compliance.obligations
    is_same = context.is_same(service.store.get(record_id).data.proposed_by)
    made = service.decide(
        record_id, data.version, context.user.email, approve=data.approve, is_same=is_same
    )
    context.audit("compliance.decide", resource=made.name, approve=data.approve, note=data.note)
    return made


@router.get("/compliance/obligations/{record_id}/history")
def obligation_history(context: Reader, record_id: UUID) -> list[Change]:
    return context.services.compliance.obligations.store.history(record_id)


# --- controls ------------------------------------------------------------------------------------


@router.get("/compliance/controls")
def overview(context: Reader, at: datetime | None = None) -> dict[str, Any]:
    """Every control with its state, now or as it was. Unknown, stale and untested are not passed."""
    return context.services.compliance.overview(at)


@router.get("/compliance/assessment")
def assessment(context: Reader, at: datetime | None = None) -> list[dict[str, Any]]:
    """Every clause of the approved obligations. It is no certificate and no legal opinion."""
    return context.services.compliance.assess(at)


@router.put("/compliance/measuring", status_code=204)
def turn(context: Admin, data: Switch) -> None:
    context.services.compliance.turn(context.user.email, on=data.on)
    context.audit("compliance.measuring", resource="controls", on=data.on)


@router.post("/compliance/controls/{control_id}/measure")
def measure(context: Writer, control_id: str) -> list[dict[str, Any]]:
    found = context.services.compliance.measure(control_id)
    context.audit("compliance.measure", resource=control_id, states=[r["state"] for r in found])
    return found


@router.get("/compliance/controls/{control_id}/results")
def results(context: Reader, control_id: str) -> list[dict[str, Any]]:
    return context.services.compliance.results(control_id)


@router.post("/compliance/controls/{control_id}/results", status_code=201)
def enter(context: Writer, control_id: str, data: ManualResult) -> dict[str, Any]:
    made = context.services.compliance.enter(control_id, data, context.user.email)
    context.audit("compliance.result", resource=control_id, state=data.state)
    return made


@router.post("/compliance/results/{result_id}/review")
def review(context: Approver, result_id: UUID) -> dict[str, Any]:
    service = context.services.compliance
    made = service.review(
        result_id, context.user.email, is_same=context.is_same(service.result(result_id)["made_by"])
    )
    context.audit("compliance.review", resource=made["control"], state=made["state"])
    return made


@router.put("/compliance/controls/{control_id}/setting")
def save_setting(context: Writer, control_id: str, data: ControlSetting) -> Record[ControlSetting]:
    made = context.services.compliance.save_setting(control_id, data, context.user.email)
    context.audit(
        "compliance.control",
        resource=control_id,
        **data.model_dump(exclude={"asked_by", "decided_by"}),
    )
    return made


@router.post("/compliance/controls/{control_id}/setting/decision")
def decide_setting(context: Approver, control_id: str, data: Decision) -> Record[ControlSetting]:
    """Whether a control does not apply."""
    service = context.services.compliance
    setting = service.setting(control_id)
    is_same = context.is_same(setting.asked_by) if setting else False
    made = service.decide_setting(
        control_id, context.user.email, approve=data.approve, is_same=is_same
    )
    context.audit("compliance.control_decide", resource=control_id, approve=data.approve)
    return made


@router.get("/compliance/scopes")
def scopes(context: Reader) -> list[Record[ScopeInput]]:
    return context.services.compliance.scopes.all()


class NamedScope(ScopeInput):
    name: RecordName


@router.post("/compliance/scopes", status_code=201)
def add_scope(context: Writer, data: NamedScope) -> Record[ScopeInput]:
    made = context.services.compliance.scopes.create(
        data.name, ScopeInput(**data.model_dump(exclude={"name"})), context.user.email
    )
    context.audit("compliance.scope", resource=data.name, sources=data.sources)
    return made


@router.delete("/compliance/scopes/{record_id}", status_code=204)
def delete_scope(context: Writer, record_id: UUID) -> None:
    context.audit(
        "compliance.scope_delete",
        resource=context.services.compliance.scopes.delete(record_id, context.user.email),
    )


@router.get("/compliance/exceptions")
def exceptions(context: Reader) -> list[dict[str, Any]]:
    return context.services.compliance.exceptions()


@router.post("/compliance/controls/{control_id}/exceptions", status_code=201)
def ask_exception(context: Writer, control_id: str, data: ExceptionInput) -> dict[str, Any]:
    made = context.services.compliance.ask_exception(control_id, data, context.user.email)
    context.audit(
        "compliance.exception_ask",
        resource=control_id,
        until=data.until.isoformat(),
        reason=data.reason,
    )
    return made


@router.post("/compliance/exceptions/{exception_id}/decision")
def decide_exception(context: Approver, exception_id: UUID, data: Decision) -> dict[str, Any]:
    service = context.services.compliance
    asked = next((e for e in service.exceptions() if e["id"] == exception_id), None)
    is_same = context.is_same(asked["asked_by"]) if asked else False
    made = service.decide_exception(
        exception_id, context.user.email, approve=data.approve, is_same=is_same
    )
    context.audit("compliance.exception_decide", resource=made["control"], approve=data.approve)
    return made


@router.post("/compliance/exceptions/{exception_id}/end")
def end_exception(context: Writer, exception_id: UUID) -> dict[str, Any]:
    made = context.services.compliance.end_exception(exception_id)
    context.audit("compliance.exception_end", resource=made["control"])
    return made


# --- findings ------------------------------------------------------------------------------------


@router.get("/findings")
def findings(
    context: Reader, status: Annotated[str, Query(pattern="^(|open|working|retest|closed)$")] = ""
) -> list[dict[str, Any]]:
    return context.services.findings.all(status)


@router.post("/findings", status_code=201)
def add_finding(context: Writer, data: FindingInput) -> dict[str, Any]:
    if data.audit_id:
        raise ForbiddenError("Findings of an audit belong to its team.")
    made = context.services.findings.create(data, context.user.email)
    context.audit(
        "finding.create", resource=f"{made['number']} {made['title']}", severity=data.severity
    )
    return made


@router.get("/findings/{finding_id}")
def finding(context: Reader, finding_id: UUID) -> dict[str, Any]:
    return context.services.findings.get(finding_id)


@router.patch("/findings/{finding_id}")
def change_finding(context: Writer, finding_id: UUID, data: FindingUpdate) -> dict[str, Any]:
    made = context.services.findings.update(finding_id, data, context.user.email)
    context.audit(
        "finding.update",
        resource=f"{made['number']} {made['title']}",
        changes=data.model_dump(exclude_none=True, mode="json"),
    )
    return made


@router.post("/findings/{finding_id}/retest")
def retest(context: Approver, finding_id: UUID, data: Retest) -> dict[str, Any]:
    made = context.services.findings.retest(
        finding_id, data, context.user.email, same_person=context.is_same
    )
    context.audit(
        "finding.retest", resource=f"{made['number']} {made['title']}", passed=data.passed
    )
    return made


class Why(BaseModel):
    why: str = Field(min_length=10, max_length=2000)


@router.post("/findings/{finding_id}/reopen")
def reopen(context: Writer, finding_id: UUID, data: Why) -> dict[str, Any]:
    made = context.services.findings.reopen(finding_id, data.why, context.user.email)
    context.audit("finding.reopen", resource=f"{made['number']} {made['title']}", why=data.why)
    return made


# --- duties and referrals ------------------------------------------------------------------------


@router.get("/duties")
def duties(context: CaseReader, case_id: UUID | None = None) -> list[dict[str, Any]]:
    """The times to tell an authority. Cases that a person may not see are not among them."""
    return context.services.duties.all(case_id)


@router.post("/cases/{case_id}/duties")
def open_duties(context: Writer, case_id: UUID) -> list[dict[str, Any]]:
    made = context.services.duties.open_for(case_id, context.user.email)
    context.audit("duty.open", resource=str(case_id), opened=len(made))
    return made


@router.get("/duties/{duty_id}/history")
def duty_history(context: CaseReader, duty_id: UUID) -> list[dict[str, Any]]:
    _duty(context, duty_id)
    return context.services.duties.history(duty_id)


def _duty(context: Context, duty_id: UUID) -> dict[str, Any]:
    found = next((d for d in context.services.duties.all() if d["id"] == duty_id), None)
    if found is None:
        raise NotFoundError("This duty does not exist.")
    return found


@router.post("/duties/{duty_id}/assessment")
def assess(context: Writer, duty_id: UUID, data: Assessment) -> dict[str, Any]:
    made = context.services.duties.assess(duty_id, data, context.user.email)
    context.audit("duty.assess", resource=made["clause"], is_needed=data.is_needed, why=data.why)
    return made


@router.put("/duties/{duty_id}/draft")
def draft(context: Writer, duty_id: UUID, data: Draft) -> dict[str, Any]:
    made = context.services.duties.draft(duty_id, data, context.user.email)
    context.audit("duty.draft", resource=made["clause"])
    return made


@router.post("/duties/{duty_id}/approval")
def approve_duty(context: Approver, duty_id: UUID) -> dict[str, Any]:
    is_same = context.is_same(_duty(context, duty_id)["drafted_by"])
    made = context.services.duties.approve(duty_id, context.user.email, is_same=is_same)
    context.audit("duty.approve", resource=made["clause"])
    return made


@router.post("/duties/{duty_id}/receipt")
def receipt(context: Writer, duty_id: UUID, data: Receipt) -> dict[str, Any]:
    """OriSOC sends nothing. A person sent it and enters what the authority answered."""
    made = context.services.duties.sent(duty_id, data, context.user.email)
    context.audit("duty.receipt", resource=made["clause"], reference=data.reference)
    return made


@router.get("/referrals")
def referrals(context: Restricted) -> list[dict[str, Any]]:
    context.audit("referral.read", resource="all")
    return context.services.duties.referrals()


@router.post("/referrals", status_code=201)
def refer(
    context: Annotated[Context, Depends(require("cases:write"))], data: ReferralInput
) -> dict[str, Any]:
    """Everybody who works on cases can refer. Who may not read referrals gets only the number back."""
    made = context.services.duties.refer(data, context.user.email)
    context.audit("referral.create", resource=str(made["id"]), kind=data.kind)
    return (
        made
        if "restricted:read" in context.permissions
        else {"id": made["id"], "status": made["status"]}
    )


@router.post("/referrals/{referral_id}/decision")
def decide_referral(
    context: Restricted, referral_id: UUID, data: ReferralDecision
) -> dict[str, Any]:
    made = context.services.duties.decide_referral(referral_id, data, context.user.email)
    context.audit("referral.decide", resource=str(referral_id), status=data.status)
    return made


# --- audits --------------------------------------------------------------------------------------


class AuditInput(Audit):
    name: RecordName
    version: int = Field(default=0, ge=0)


class PaperInput(Paper):
    name: RecordName
    version: int = Field(default=0, ge=0)


class Conclusion(BaseModel):
    text: str = Field(min_length=20, max_length=10_000)


class SampleResult(BaseModel):
    items: list[ItemResult] = Field(max_length=2000)
    conclusion: str = Field(min_length=10, max_length=4000)


class Comment(BaseModel):
    accept: bool
    comment: str = Field(default="", max_length=4000)


class Answer(BaseModel):
    text: str = Field(min_length=3, max_length=20_000)
    evidence: list[dict[str, str]] = Field(default_factory=list, max_length=100)


def _audit(data: AuditInput) -> Audit:
    return Audit(**data.model_dump(exclude={"name", "version"}))


def _seen(context: Context, audit_id: UUID) -> Record[Audit]:
    """Who may read audits sees all. An auditor from outside sees those that name him, while he is engaged."""
    service = context.services.audits
    found = service.audits.get(audit_id)
    if "audits:read" in context.permissions:
        return found
    if context.user.email not in found.data.people():
        raise NotFoundError("This audit does not exist.")
    if context.user.role == "auditor" and not any(
        e.period_start <= found.data.start and found.data.end <= e.period_end
        for e in engagements(context.services.pg, context.user.email)
    ):
        raise ForbiddenError("Your engagement does not cover the period of this audit.")
    return found


def _may_see_restricted(context: Context) -> bool:
    return "restricted:read" in context.permissions


@router.get("/audits/programs")
def audit_programs(context: Reader) -> list[dict[str, Any]]:
    return [p.model_dump() for p in programs().values()]


@router.get("/audits/populations")
def audit_populations(context: Evidence) -> list[dict[str, Any]]:
    return [{"name": n, "title": p.title, "about": p.about, "includes": p.includes, "restricted": p.restricted}
            for n, p in POPULATIONS.items()]  # fmt: skip


@router.get("/audits/plan/{year}")
def read_plan(context: AuditReader, year: int) -> dict[str, Any] | None:
    return context.services.audits.plan(year)


@router.put("/audits/plan")
def save_plan(
    context: AuditWriter, data: Plan, version: Annotated[int, Query(ge=0)] = 0
) -> Record[Plan]:
    made = context.services.audits.save_plan(data, context.user.email, version)
    context.audit("audit.plan", resource=str(data.year), items=len(data.items))
    return made


@router.post("/audits/plan/{year}/approval")
def approve_plan(context: Approver, year: int) -> Record[Plan]:
    made = context.services.audits.approve_plan(year, context.user.email)
    context.audit("audit.plan_approve", resource=str(year))
    return made


@router.get("/audits/requests")
def my_requests(
    context: Annotated[Context, Depends(require("reports:read"))],
) -> list[dict[str, Any]]:
    """What auditors asked of the person who is signed in."""
    return context.services.audits.requests(asked_of=context.user.email)


@router.post("/audits/requests/{request_id}/answer")
def answer_request(
    context: Annotated[Context, Depends(require("reports:read"))], request_id: UUID, data: Answer
) -> dict[str, Any]:
    made = context.services.audits.answer(request_id, data.text, data.evidence, context.user.email)
    context.audit("audit.answer", resource=made["title"])
    return made


@router.post("/audits/requests/{request_id}/decision")
def settle_request(context: Evidence, request_id: UUID, data: Comment) -> dict[str, Any]:
    made = context.services.audits.settle(request_id, context.user.email, accept=data.accept)
    context.audit("audit.request_decide", resource=made["title"], accept=data.accept)
    return made


@router.get("/audits")
def audits(context: Evidence) -> list[Record[Audit]]:
    found = context.services.audits.audits.all()
    if "audits:read" in context.permissions:
        return found
    return [a for a in found if context.user.email in a.data.people()]


@router.post("/audits", status_code=201)
def create_audit(context: AuditWriter, data: AuditInput) -> Record[Audit]:
    made = context.services.audits.create(data.name, _audit(data), context.user.email)
    context.audit("audit.create", resource=data.name, kind=data.kind)
    return made


@router.get("/audits/{audit_id}")
def read_audit(context: Evidence, audit_id: UUID) -> dict[str, Any]:
    _seen(context, audit_id)
    context.audit("audit.read", resource=str(audit_id))
    return context.services.audits.detail(audit_id)


@router.put("/audits/{audit_id}")
def update_audit(context: AuditWriter, audit_id: UUID, data: AuditInput) -> Record[Audit]:
    made = context.services.audits.update(
        audit_id, data.name, _audit(data), context.user.email, data.version
    )
    context.audit("audit.update", resource=data.name)
    return made


@router.post("/audits/{audit_id}/declaration")
def declare(context: Evidence, audit_id: UUID, data: Declaration) -> Record[Audit]:
    made = context.services.audits.declare(audit_id, data, context.user.email)
    context.audit("audit.declare", resource=made.name, is_independent=data.is_independent)
    return made


@router.post("/audits/{audit_id}/begin")
def begin_audit(context: AuditWriter, audit_id: UUID) -> Record[Audit]:
    made = context.services.audits.begin(audit_id, context.user.email)
    context.audit("audit.begin", resource=made.name)
    return made


@router.post("/audits/{audit_id}/conclusion")
def conclude(context: Evidence, audit_id: UUID, data: Conclusion) -> Record[Audit]:
    made = context.services.audits.finish(audit_id, data.text, context.user.email)
    context.audit("audit.conclude", resource=made.name)
    return made


@router.post("/audits/{audit_id}/close")
def close_audit(context: Evidence, audit_id: UUID, data: Comment) -> Record[Audit]:
    made = context.services.audits.close(audit_id, context.user.email, accept=data.accept)
    context.audit("audit.close", resource=made.name, accept=data.accept)
    return made


@router.post("/audits/{audit_id}/papers", status_code=201)
def add_paper(context: Evidence, audit_id: UUID, data: PaperInput) -> Record[Paper]:
    paper = Paper(**{**data.model_dump(exclude={"name", "version"}), "audit_id": audit_id})
    made = context.services.audits.save_paper(data.name, paper, context.user.email)
    context.audit("audit.paper", resource=data.name)
    return made


@router.put("/audits/papers/{paper_id}")
def change_paper(context: Evidence, paper_id: UUID, data: PaperInput) -> Record[Paper]:
    made = context.services.audits.save_paper(data.name, Paper(**data.model_dump(exclude={"name", "version"})), context.user.email,
                                              paper_id, data.version)  # fmt: skip
    context.audit("audit.paper", resource=data.name, version=made.version)
    return made


@router.post("/audits/papers/{paper_id}/review")
def review_paper(context: Evidence, paper_id: UUID, data: Comment) -> Record[Paper]:
    service = context.services.audits
    is_same = context.is_same(service.papers.get(paper_id).data.prepared_by or "nobody@invalid")
    made = service.review_paper(
        paper_id, context.user.email, accept=data.accept, comment=data.comment, is_same=is_same
    )
    context.audit("audit.paper_review", resource=made.name, accept=data.accept)
    return made


@router.get("/audits/papers/{paper_id}/history")
def paper_history(context: Evidence, paper_id: UUID) -> list[Change]:
    service = context.services.audits
    _seen(context, service.papers.get(paper_id).data.audit_id)
    return service.papers.history(paper_id)


@router.get("/audits/{audit_id}/populations/{name}")
def look_at_population(context: Evidence, audit_id: UUID, name: str) -> dict[str, Any]:
    found = _seen(context, audit_id).data
    context.audit("audit.population", resource=name, audit=str(audit_id))
    return context.services.audits.look(
        name, found.start, found.end, restricted=_may_see_restricted(context)
    )


@router.post("/audits/{audit_id}/samples", status_code=201)
def draw_sample(context: Evidence, audit_id: UUID, data: SampleInput) -> dict[str, Any]:
    _seen(context, audit_id)
    made = context.services.audits.draw_sample(
        audit_id, data, context.user.email, restricted=_may_see_restricted(context)
    )
    context.audit(
        "audit.sample",
        resource=data.title,
        population=data.population,
        method=data.method,
        size=made["size"],
    )
    return made


def _sample(context: Context, sample_id: UUID) -> dict[str, Any]:
    found = context.services.audits.sample(sample_id)
    _seen(context, found["audit_id"])
    if POPULATIONS[found["population"]].restricted and not _may_see_restricted(context):
        raise ForbiddenError("Only people who may read restricted referrals can see this.")
    return found


@router.get("/audits/samples/{sample_id}")
def read_sample(context: Evidence, sample_id: UUID) -> dict[str, Any]:
    return _sample(context, sample_id)


@router.get("/audits/samples/{sample_id}/repeat")
def repeat_sample(context: Evidence, sample_id: UUID) -> dict[str, Any]:
    """Draws the same sample again, and says what changed in the data since then."""
    _sample(context, sample_id)
    return context.services.audits.repeat(sample_id, restricted=_may_see_restricted(context))


@router.post("/audits/samples/{sample_id}/replacement")
def replace_item(context: Evidence, sample_id: UUID, data: Replacement) -> dict[str, Any]:
    _sample(context, sample_id)
    made = context.services.audits.replace(sample_id, data, context.user.email)
    context.audit("audit.sample_replace", resource=made["title"], item=data.id, why=data.why)
    return made


@router.post("/audits/samples/{sample_id}/results")
def judge_sample(context: Evidence, sample_id: UUID, data: SampleResult) -> dict[str, Any]:
    _sample(context, sample_id)
    made = context.services.audits.judge(sample_id, data.items, data.conclusion, context.user.email)
    context.audit(
        "audit.sample_result",
        resource=made["title"],
        exceptions=sum(i.result == "exception" for i in data.items),
    )
    return made


@router.post("/audits/samples/{sample_id}/review")
def review_sample(context: Evidence, sample_id: UUID) -> dict[str, Any]:
    found = _sample(context, sample_id)
    made = context.services.audits.review_sample(
        sample_id, context.user.email, is_same=context.is_same(found["made_by"])
    )
    context.audit("audit.sample_review", resource=made["title"])
    return made


@router.post("/audits/{audit_id}/requests", status_code=201)
def ask(context: Evidence, audit_id: UUID, data: RequestInput) -> dict[str, Any]:
    _seen(context, audit_id)
    made = context.services.audits.ask(audit_id, data, context.user.email)
    context.audit("audit.ask", resource=data.title, asked_of=data.asked_of)
    return made


@router.post("/audits/{audit_id}/findings", status_code=201)
def audit_finding(context: Evidence, audit_id: UUID, data: FindingInput) -> dict[str, Any]:
    found = _seen(context, audit_id)
    if context.user.email not in found.data.people():
        raise ForbiddenError("You are not on the team of this audit.")
    made = context.services.findings.create(
        data.model_copy(update={"audit_id": audit_id}), context.user.email
    )
    context.audit(
        "finding.create",
        resource=f"{made['number']} {made['title']}",
        severity=data.severity,
        audit=found.name,
    )
    return made


# --- the audit log -------------------------------------------------------------------------------


@router.get("/audit-log/checkpoints")
def checkpoints(
    context: LogReader, days: Annotated[int, Query(ge=1, le=366)] = 7
) -> dict[str, Any]:
    service = context.services.seal
    found = service.points(datetime.now(UTC) - timedelta(days=days))
    receiver = service.receiver()
    return {"checkpoints": [{k: v for k, v in p.items() if k != "tenant"} for p in reversed(found)][:500],
            "receiver": receiver.model_dump() if receiver else None, "is_ready": service.signing.is_ready}  # fmt: skip


@router.post("/audit-log/verify")
def verify_log(
    context: LogReader, days: Annotated[int, Query(ge=1, le=366)] = 30
) -> dict[str, Any]:
    """Counts every sum again. scripts/verify_audit_log.py does the same on another computer."""
    found = context.services.seal.verify(datetime.now(UTC) - timedelta(days=days))
    context.audit("audit.verify", resource=f"{days} days", problems=len(found["problems"]))
    return found


@router.put("/audit-log/receiver")
def save_receiver(context: Admin, data: Receiver) -> Receiver:
    saved = context.services.seal.save_receiver(data, context.user.email)
    context.audit(
        "audit.receiver",
        resource=data.url,
        is_enabled=data.is_enabled,
        with_records=data.with_records,
    )
    return saved


@router.get("/audit-log/export")
def export_log(context: Evidence, start: datetime, end: datetime) -> Response:
    """Whole checkpoints with their records, for the check on another computer."""
    if context.user.role == "auditor" and not any(
        e.period_start <= start and end <= e.period_end
        for e in engagements(context.services.pg, context.user.email)
    ):
        raise ForbiddenError("Your engagement does not cover this period.")
    files = context.services.seal.export(start, end)
    context.audit(
        "audit.export", resource="audit log", start=start.isoformat(), end=end.isoformat()
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return Response(out.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="audit-log-{start:%Y%m%d}-{end:%Y%m%d}.zip"'})  # fmt: skip
