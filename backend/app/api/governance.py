"""Service levels for cases, and the evidence behind controls of a framework."""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response

from app.api.deps import Context, require
from app.core.errors import ForbiddenError
from app.services.access import engagements
from app.services.store import Record, RecordName
from app.siem.assurance import POPULATIONS, TestInput, TestResult, ThirdParty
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


# --- readiness for an audit ----------------------------------------------------------------------

Evidence = Annotated[Context, Depends(require("audit:evidence"))]


def _period(context: Context, start: datetime, end: datetime) -> None:
    """Auditors see the period that they were engaged for, and nothing before or after it."""
    if context.user.role != "auditor":
        return
    mine = engagements(context.services.pg, context.user.email)
    if not any(e.period_start <= start and end <= e.period_end for e in mine):
        raise ForbiddenError("Your engagement does not cover this period.")


@router.get("/assurance/engagements")
def my_engagements(context: Evidence) -> list[dict[str, Any]]:
    """The periods that an auditor may look at."""
    return [e.model_dump(exclude={"auditors"}) for e in
            engagements(context.services.pg, context.user.email)]  # fmt: skip


@router.get("/assurance")
def assurance(
    context: Evidence, start: datetime, end: datetime, framework: str = ""
) -> dict[str, Any]:
    """Controls, tests and gaps of a period. It is no statement about compliance."""
    _period(context, start, end)
    return context.services.assurance.state(start, end, framework)


@router.get("/assurance/bundle")
def assurance_bundle(
    context: Evidence, start: datetime, end: datetime, framework: str = ""
) -> Response:
    _period(context, start, end)
    content = context.services.assurance.bundle(start, end, framework, context.user.email)
    context.audit(
        "assurance.bundle",
        resource=framework or "all",
        start=start.isoformat(),
        end=end.isoformat(),
    )
    return Response(content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="evidence-{start:%Y%m%d}-{end:%Y%m%d}.zip"'})  # fmt: skip


@router.get("/assurance/populations")
def populations(context: Evidence) -> list[dict[str, str]]:
    return [{"name": n, "title": p.title, "about": p.about} for n, p in POPULATIONS.items()]


@router.get("/assurance/populations/{name}")
def population(context: Evidence, name: str, start: datetime, end: datetime) -> dict[str, Any]:
    _period(context, start, end)
    items = context.services.assurance.population(name, start, end)
    return {"count": len(items), "items": items[:1000]}


@router.post("/assurance/tests", status_code=201)
def start_test(context: Writer, data: TestInput) -> dict[str, Any]:
    made = context.services.assurance.start(data, context.user.email)
    context.audit(
        "control.test",
        resource=str(data.control_id),
        test=str(made["id"]),
        population=made["population"],
    )
    return made


@router.get("/assurance/tests/{test_id}")
def read_test(context: Evidence, test_id: UUID) -> dict[str, Any]:
    found = context.services.assurance.test(test_id)
    _period(context, found["from_ts"], found["to_ts"])
    return found


@router.post("/assurance/tests/{test_id}/result")
def finish_test(context: Writer, test_id: UUID, data: TestResult) -> dict[str, Any]:
    found = context.services.assurance.finish(test_id, data, context.user.email)
    context.audit("control.test_result", resource=str(test_id), result=found["result"],
                  exceptions=found["exceptions"])  # fmt: skip
    return found


@router.post("/assurance/tests/{test_id}/review")
def review_test(context: Writer, test_id: UUID) -> dict[str, Any]:
    services = context.services
    tester = services.users.by_email(services.assurance.test(test_id)["tested_by"])
    is_same = bool(tester and services.access.same_person(tester.id, context.user.id))
    found = services.assurance.review(test_id, context.user.email, is_same=is_same)
    context.audit("control.test_review", resource=str(test_id))
    return found


class ThirdPartyInput(ThirdParty):
    name: RecordName


@router.get("/third-parties")
def third_parties(context: Reader) -> list[Record[ThirdParty]]:
    return context.services.assurance.third_parties.all()


@router.post("/third-parties", status_code=201)
def create_third_party(context: Writer, data: ThirdPartyInput) -> Record[ThirdParty]:
    made = context.services.assurance.third_parties.create(
        data.name, ThirdParty(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    context.audit("third_party.create", resource=data.name)
    return made


@router.put("/third-parties/{record_id}")
def update_third_party(
    context: Writer, record_id: UUID, data: ThirdPartyInput
) -> Record[ThirdParty]:
    made = context.services.assurance.third_parties.update(
        record_id, data.name, ThirdParty(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    context.audit("third_party.update", resource=data.name)
    return made
