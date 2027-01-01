from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field

from app.api.deps import Context, require
from app.core.config import Severity
from app.core.errors import BadRequestError, ForbiddenError
from app.services.semantic import TimeRange
from app.siem import trace
from app.siem.cases import Case, CaseInput, CasePage, CaseStatus, CaseUpdate, EvidenceInput
from app.siem.investigation import Analysis
from app.siem.reports import ReportInfo
from app.siem.trace import RelatedCase

router = APIRouter(prefix="/cases", tags=["cases"])
Reader = Annotated[Context, Depends(require("cases:read"))]
Writer = Annotated[Context, Depends(require("cases:write"))]
Packager = Annotated[Context, Depends(require("exports:read"))]


class AlertIds(BaseModel):
    alert_ids: list[UUID] = Field(min_length=1, max_length=200)


def _check_assignee(context: Context, email: str | None) -> None:
    if not email:
        return
    users = context.services.users
    for user in users.all(context.tenant):
        if user.email == email and user.is_active and "cases:write" in users.permissions(user):
            return
    raise BadRequestError("This person does not exist or cannot work on cases.")


def _check_compartment(context: Context, name: str | None) -> None:
    """A case in a compartment that the person is not in would be lost for them at once."""
    if name and (context.services.sight.compartments.named(name) is None
                 or name in context.view.compartments):  # fmt: skip
        raise BadRequestError("There is no such compartment, or you are not in it.")


@router.get("")
def list_cases(
    context: Reader,
    status: Annotated[list[CaseStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    assignee: Annotated[str, Query(max_length=254)] = "",
    search: Annotated[str, Query(max_length=200)] = "",
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> CasePage:
    return context.services.cases.page(
        status=list(status or []), severity=list(severity or []), assignee=assignee, search=search,
        page=page, page_size=page_size,
    )  # fmt: skip


@router.post("", status_code=201)
def create_case(context: Writer, data: CaseInput) -> Case:
    _check_assignee(context, data.assignee)
    _check_compartment(context, data.compartment)
    case = context.services.cases.create(data, context.user.email)
    context.audit("case.create", resource=f"#{case.number}", title=case.title,
                  alerts=len(data.alert_ids))  # fmt: skip
    return case


@router.get("/by-alert/{alert_id}")
def case_of_alert(context: Reader, alert_id: UUID) -> Case | None:
    return context.services.cases.for_alert(alert_id)


@router.get("/{case_id}")
def get_case(context: Reader, case_id: UUID) -> dict[str, Any]:
    return context.services.cases.detail(case_id)


@router.patch("/{case_id}")
def update_case(context: Writer, case_id: UUID, change: CaseUpdate) -> Case:
    _check_assignee(context, change.assignee)
    case = context.services.cases.update(case_id, change, context.user.email)
    changed = change.model_dump(exclude_none=True, exclude={"note", "description"})
    context.audit("case.update", resource=f"#{case.number}", **changed, note=bool(change.note))
    return case


class PauseReason(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


@router.get("/{case_id}/service-levels")
def case_service_levels(context: Reader, case_id: UUID) -> dict[str, Any]:
    """How much of the time counted so far, for each step."""
    return context.services.service_levels.of_case(case_id)


@router.post("/{case_id}/steps/{step}", status_code=204)
def reach_step(
    context: Writer, case_id: UUID, step: Literal["triage", "contain", "recover"]
) -> None:
    context.services.service_levels.reach(case_id, step, context.user.email)
    context.audit("case.step", resource=str(case_id), step=step)


@router.post("/{case_id}/pause", status_code=204)
def pause_case(context: Writer, case_id: UUID, data: PauseReason) -> None:
    """While the case waits for somebody outside, the time does not count."""
    context.services.service_levels.pause(case_id, data.reason, context.user.email)
    context.audit("case.pause", resource=str(case_id), reason=data.reason)


@router.post("/{case_id}/resume", status_code=204)
def resume_case(context: Writer, case_id: UUID) -> None:
    context.services.service_levels.resume(case_id, context.user.email)
    context.audit("case.resume", resource=str(case_id))


@router.get("/{case_id}/package")
def evidence_package(context: Packager, case_id: UUID, redact: bool = False) -> Response:
    """A ZIP file with everything about the case and a list of check sums."""
    if "logs:read" not in context.permissions or "cases:read" not in context.permissions:
        raise ForbiddenError("The package holds events and the case, so you need both rights.")
    services = context.services
    levels = services.service_levels.of_case(case_id)
    content, summary = services.packages.build(
        case_id, context.user.email, redact=redact, levels=levels
    )
    context.audit("case.package", resource=f"#{summary['number']}", summary=summary)
    name = f"case-{summary['number']}{'-redacted' if redact else ''}.zip"
    return Response(content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "X-Sums-SHA256": summary["sums_sha256"]})  # fmt: skip


@router.get("/{case_id}/related")
def related_cases(context: Reader, case_id: UUID) -> list[RelatedCase]:
    """Other cases with the same people, computers, addresses or indicators, and why."""
    context.services.cases.get(case_id)
    return trace.related_cases(context.services.cases, case_id)


@router.post("/{case_id}/alerts")
def add_alerts(context: Writer, case_id: UUID, data: AlertIds) -> Case:
    case = context.services.cases.add_alerts(case_id, data.alert_ids, context.user.email)
    context.audit("case.add_alerts", resource=f"#{case.number}", alerts=len(data.alert_ids))
    return case


@router.delete("/{case_id}/alerts/{alert_id}", status_code=204)
def remove_alert(context: Writer, case_id: UUID, alert_id: UUID) -> None:
    context.services.cases.remove_alert(case_id, alert_id, context.user.email)
    context.audit("case.remove_alert", resource=str(case_id), alert=str(alert_id))


@router.post("/{case_id}/analysis")
def analyze(
    context: Annotated[Context, Depends(require("assistant:use"))], case_id: UUID
) -> Analysis:
    """Observations with the ids of events, and apart from them hypotheses and next steps."""
    _check_reader(context)
    analysis = context.services.investigator.case(case_id, context.user.email)
    context.audit("case.analyze", resource=str(case_id), written_by=analysis.written_by)
    return analysis


def _check_reader(context: Context) -> None:
    if "cases:read" not in context.permissions:
        raise ForbiddenError("Your role does not allow this.")


@router.post("/{case_id}/report", status_code=201)
def case_report(
    context: Annotated[Context, Depends(require("exports:read"))], case_id: UUID
) -> ReportInfo:
    """The investigation report of a case, as PDF and CSV under Reports."""
    _check_reader(context)
    reports = context.services.reports
    detail = context.services.cases.detail(case_id)
    case: Case = detail["case"]
    analysis = next(
        (a["data"] for a in reversed(detail["activity"]) if a["kind"] == "analysis"), None
    )
    end = max(case.closed_at or datetime.now(UTC), case.created_at + timedelta(minutes=1))
    report = reports.save(
        "case", f"Case #{case.number}: {case.title}", TimeRange(start=case.created_at, end=end),
        reports.case_sections(detail, analysis), context.user.email,
    )  # fmt: skip
    context.audit("report.create", resource=report.title, kind="case")
    return report


@router.post("/{case_id}/evidence", status_code=201)
def add_evidence(context: Writer, case_id: UUID, data: EvidenceInput) -> dict[str, Any]:
    evidence = context.services.cases.add_evidence(case_id, data, context.user.email)
    context.audit("case.add_evidence", resource=str(case_id), kind=data.kind,
                  sha256=evidence["sha256"])  # fmt: skip
    return evidence
