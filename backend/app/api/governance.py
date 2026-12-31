"""Service levels for cases, and the evidence behind controls of a framework."""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.siem.controls import TEMPLATES, Control, ControlInput
from app.siem.service_levels import ServiceLevels

router = APIRouter(tags=["governance"])
Reader = Annotated[Context, Depends(require("reports:read"))]
Writer = Annotated[Context, Depends(require("reports:write"))]
CaseReader = Annotated[Context, Depends(require("cases:read"))]


@router.get("/service-levels")
def read_service_levels(context: CaseReader) -> ServiceLevels:
    return context.services.service_levels.levels()


@router.put("/service-levels")
def save_service_levels(context: Writer, data: ServiceLevels) -> ServiceLevels:
    saved = context.services.service_levels.save(data, context.user.email)
    context.audit("service_levels.update", resource="cases", settings=data.model_dump(mode="json"))
    return saved


@router.get("/service-levels/report")
def service_level_report(
    context: CaseReader, start: Annotated[datetime, Query()], end: Annotated[datetime, Query()]
) -> dict[str, Any]:
    """Median and 90th percentile for each severity and step, with the number of cases that each
    figure is made of, and the steps that nobody wrote down."""
    return context.services.service_levels.report(start, end)


@router.get("/controls")
def list_controls(context: Reader) -> list[Control]:
    return context.services.controls.all()


@router.get("/controls/templates")
def templates(context: Reader) -> list[ControlInput]:
    return TEMPLATES


@router.post("/controls/templates/{framework:path}")
def add_templates(context: Writer, framework: str) -> dict[str, int]:
    added = context.services.controls.add_templates(framework, context.user.email)
    context.audit("control.add_list", resource=framework, added=added)
    return {"added": added}


@router.post("/controls", status_code=201)
def create_control(context: Writer, data: ControlInput) -> Control:
    made = context.services.controls.create(data, context.user.email)
    context.audit("control.create", resource=f"{made.framework} {made.control}")
    return made


@router.put("/controls/{control_id}")
def update_control(context: Writer, control_id: UUID, data: ControlInput) -> Control:
    """Also takes the last review back, because something else was looked at then."""
    made = context.services.controls.update(control_id, data, context.user.email)
    context.audit("control.update", resource=f"{made.framework} {made.control}",
                  control=data.model_dump(mode="json"))  # fmt: skip
    return made


@router.delete("/controls/{control_id}", status_code=204)
def delete_control(context: Writer, control_id: UUID) -> None:
    context.services.controls.delete(control_id)
    context.audit("control.delete", resource=str(control_id))


@router.get("/controls/{control_id}/evidence")
def control_evidence(
    context: Reader, control_id: UUID, days: Annotated[int, Query(ge=1, le=366)] = 30
) -> dict[str, Any]:
    """What exists for a period, and what is missing. It is no statement about compliance."""
    return context.services.controls.evidence(context.services.controls.get(control_id), days)


@router.post("/controls/{control_id}/review")
def review_control(
    context: Writer, control_id: UUID, days: Annotated[int, Query(ge=1, le=366)] = 30
) -> dict[str, Any]:
    found = context.services.controls.review(control_id, context.user.email, days)
    context.audit("control.review", resource=f"{found['control'].framework} "
                  f"{found['control'].control}", days=days)  # fmt: skip
    return found
