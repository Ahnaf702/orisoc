from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel

from app.api.deps import Context, require
from app.services.semantic import TimeRange
from app.siem.reports import Kind, ReportInfo, Schedule, ScheduleInput

router = APIRouter(prefix="/reports", tags=["reports"])
Reader = Annotated[Context, Depends(require("reports:read"))]
Writer = Annotated[Context, Depends(require("reports:write"))]


class ReportRequest(BaseModel):
    kind: Kind
    range: TimeRange


@router.get("")
def recent(context: Reader) -> list[ReportInfo]:
    return context.services.reports.recent()


@router.post("", status_code=201)
def create(
    context: Annotated[Context, Depends(require("exports:read"))], data: ReportRequest
) -> ReportInfo:
    report = context.services.reports.create(data.kind, data.range, context.user.email)
    context.audit("report.create", resource=report.title, kind=data.kind)
    return report


@router.get("/schedules")
def schedules(context: Reader) -> list[Schedule]:
    return context.services.reports.schedules()


@router.put("/schedules")
def save_schedule(context: Writer, data: ScheduleInput) -> Schedule:
    schedule = context.services.reports.save_schedule(data, context.user.email)
    context.audit("report.schedule", resource=data.name, **data.model_dump(exclude={"name"}))
    return schedule


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(context: Writer, schedule_id: UUID) -> None:
    context.services.reports.delete_schedule(schedule_id)
    context.audit("report.unschedule", resource=str(schedule_id))


@router.get("/{report_id}.{form}")
def download(context: Reader, report_id: UUID, form: Literal["pdf", "csv"]) -> Response:
    name, body = context.services.reports.content(report_id, form)
    context.audit("report.download", resource=name)
    kind = "application/pdf" if form == "pdf" else "text/csv; charset=utf-8"
    return Response(body, media_type=kind,
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})  # fmt: skip


@router.delete("/{report_id}", status_code=204)
def delete(context: Writer, report_id: UUID) -> None:
    context.services.reports.delete(report_id)
    context.audit("report.delete", resource=str(report_id))
