"""Reports: the catalog, own designs, runs with their revisions, schedules, links and boards' data."""

import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.core.errors import BadRequestError, ForbiddenError
from app.reporting.catalog import (
    BusinessCalendar,
    Design,
    DesignInput,
    Language,
    Template,
    templates,
)
from app.reporting.datasets import DATASETS, Period, read
from app.reporting.engine import Correction, LinkInput, Policy, ReportEngine, RunInput
from app.reporting.formats import TYPES, Form
from app.reporting.metrics import STATES, WORK, dictionary, measure
from app.reporting.metrics import version as dictionary_version
from app.reporting.schedule import ReportSchedule, ScheduleInput, ScheduleService, slots
from app.reporting.setup import rights_from, scheduler
from app.services.store import Change, Record

logger = logging.getLogger("reporting")
router = APIRouter(prefix="/reporting", tags=["reporting"])
Reader = Annotated[Context, Depends(require("reports:read"))]
Exporter = Annotated[Context, Depends(require("exports:read"))]
Author = Annotated[Context, Depends(require("reports:author"))]
Planner = Annotated[Context, Depends(require("reports:write"))]
Approver = Annotated[Context, Depends(require("reports:approve"))]
Sharer = Annotated[Context, Depends(require("reports:share"))]


def _engine(context: Context) -> ReportEngine:
    return ReportEngine(context.services.pg, context.view)


def _schedules(context: Context) -> ScheduleService:
    s = context.services.platform.services(context.tenant)
    return scheduler(s.settings, s.pg, s.db, s.ai)


def _period(start: datetime | None, end: datetime | None, case_id: UUID | None = None) -> Period:
    now = datetime.now(UTC)
    last = end or now
    first = start or last - timedelta(days=1)
    if not first < last or last - first > timedelta(days=400):
        raise BadRequestError(
            "The period has to begin before it ends, and covers at most 400 days."
        )
    return Period(first, last, now, case_id)


def _open(context: Context, run_id: UUID) -> dict[str, Any]:
    """The run, when this person may read it now. A refusal is kept with the report."""
    engine = _engine(context)
    row = engine.get(run_id)
    if why := engine.refusal(row, context.permissions):
        engine.note(run_id, context.user.email, "denied", why=why)
        context.audit("report.read", resource=str(run_id), outcome="denied", why=why)
        raise ForbiddenError(why)
    return row


def _file(name: str, form: str, content: bytes) -> Response:
    return Response(content, media_type=TYPES[form], headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store, private", "X-Content-Type-Options": "nosniff"})  # fmt: skip


# --- what there is ---------------------------------------------------------------------------------


@router.get("/catalog")
def catalog(context: Reader) -> dict[str, Any]:
    """Every named report with the rights that its data need, and the own ones."""

    def item(t: Template) -> dict[str, Any]:
        return {
            **t.model_dump(exclude={"parts", "brand"}),
            "parts": len(t.parts),
            "missing": sorted(set(t.needs) - context.permissions),
        }

    return {
        "templates": [item(t) for t in templates().values()],
        "own": [item(t) for t in _engine(context).designs.own()],
    }


@router.get("/catalog/{name}")
def template(context: Reader, name: str) -> Template:
    return _engine(context).designs.find(name)


@router.get("/datasets")
def datasets(context: Reader) -> list[dict[str, Any]]:
    return [{"id": d.id, "title": d.title, "columns": d.columns, "needs": d.needs, "source": d.source, "is_state": d.is_state, "is_for_case": d.is_for_case,
             "chart": d.chart, "limits": d.limits, "may_read": set(d.needs) <= context.permissions} for d in DATASETS.values()]  # fmt: skip


@router.get("/datasets/{name}")
def dataset(context: Reader, name: str, start: AwareDatetime | None = None, end: AwareDatetime | None = None, case_id: UUID | None = None,
            limit: Annotated[int, Query(ge=1, le=1000)] = 100) -> dict[str, Any]:  # fmt: skip
    """One table, with the rights and the view of the person who asks."""
    found = DATASETS.get(name)
    if found is None:
        raise BadRequestError(f"There is no dataset named {name}.")
    period = _period(start, end, case_id)
    return {
        **read(found, context.services, period, context.permissions, limit).plain(),
        "snapshot_at": period.now,
    }


@router.get("/metrics")
def metrics(context: Reader) -> dict[str, Any]:
    """The dictionary: what each figure means, how it is counted and what stays out."""
    return {
        "version": dictionary_version(),
        "metrics": [
            {**m.model_dump(), "needs": WORK[m.id][0], "is_state": m.id in STATES}
            for m in dictionary().values()
        ],
    }


@router.get("/metrics/{name}")
def metric(
    context: Reader,
    name: str,
    start: AwareDatetime | None = None,
    end: AwareDatetime | None = None,
    compare: bool = True,
) -> dict[str, Any]:
    if name not in WORK:
        raise BadRequestError(f"There is no metric named {name}.")
    return measure(
        name, context.services, _period(start, end), context.permissions, compare=compare
    ).plain()


# --- own designs -----------------------------------------------------------------------------------


@router.get("/designs")
def designs(context: Reader) -> list[Record[Design]]:
    return _engine(context).designs.store.all()


@router.post("/designs", status_code=201)
def create_design(context: Author, data: DesignInput) -> Record[Design]:
    made = _engine(context).designs.store.create(
        data.name, Design(**data.model_dump(exclude={"name", "version"})), context.user.email
    )
    context.audit("report.design", resource=data.name, parts=len(data.parts))
    return made


@router.put("/designs/{record_id}")
def update_design(context: Author, record_id: UUID, data: DesignInput) -> Record[Design]:
    made = _engine(context).designs.store.update(
        record_id,
        data.name,
        Design(**data.model_dump(exclude={"name", "version"})),
        context.user.email,
        data.version or 1,
    )
    context.audit("report.design", resource=data.name, version=made.version)
    return made


@router.get("/designs/{record_id}/history")
def design_history(context: Reader, record_id: UUID) -> list[Change]:
    return _engine(context).designs.store.history(record_id)


@router.post("/designs/{record_id}/restore/{version}")
def restore_design(context: Author, record_id: UUID, version: int) -> Record[Design]:
    made = _engine(context).designs.store.restore(record_id, version, context.user.email)
    context.audit("report.design", resource=made.name, restored=version)
    return made


@router.delete("/designs/{record_id}", status_code=204)
def delete_design(context: Author, record_id: UUID) -> None:
    context.audit(
        "report.design_delete",
        resource=_engine(context).designs.store.delete(record_id, context.user.email),
    )


class Preview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template: str = ""
    design: DesignInput | None = None
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    case_id: UUID | None = None


@router.post("/preview")
def preview(context: Reader, data: Preview) -> dict[str, Any]:
    """The first rows of each part. Nothing is kept, and the rights are those of the reader."""
    engine = _engine(context)
    if data.design:
        d = data.design
        chosen = Template(
            id="preview",
            title=d.name,
            title_bn=d.title_bn,
            audience="own",
            audience_title="",
            data_class=d.data_class,
            every=[],
            parts=d.parts,
            brand=d.brand,
            version="preview",
        )
    else:
        chosen = engine.designs.find(data.template)
    doc, needs = engine.build(
        context.services,
        chosen,
        _period(data.start, data.end, data.case_id),
        context.permissions,
        rows=20,
    )
    return {"snapshot": doc, "needs": needs}


# --- settings --------------------------------------------------------------------------------------


@router.get("/calendar")
def calendar(context: Reader) -> BusinessCalendar:
    return _engine(context).designs.calendar()


@router.put("/calendar")
def save_calendar(context: Planner, data: BusinessCalendar) -> BusinessCalendar:
    made = _engine(context).designs.save_calendar(data, context.user.email)
    context.audit(
        "report.calendar", resource=data.timezone, holidays=len(data.holidays), shifts=data.shifts
    )
    return made


@router.get("/policy")
def policy(context: Reader) -> Policy:
    return _engine(context).policy()


@router.put("/policy")
def save_policy(
    context: Annotated[Context, Depends(require("users:manage", proof=True))], data: Policy
) -> Policy:
    made = _engine(context).save_policy(data, context.user.email)
    context.audit(
        "report.policy",
        resource="recipients",
        recipients=len(data.recipients),
        watermark=data.watermark,
    )
    return made


# --- runs ------------------------------------------------------------------------------------------


@router.get("/runs")
def runs(
    context: Reader,
    template: Annotated[str, Query(max_length=80)] = "",
    status: Annotated[str, Query(max_length=20)] = "",
) -> dict[str, Any]:
    return _engine(context).recent(context.permissions, template=template, status=status)


@router.post("/runs", status_code=202)
def start_run(
    context: Exporter,
    data: RunInput,
    response: Response,
    idempotency_key: Annotated[str, Header(max_length=100)] = "",
) -> dict[str, Any]:
    """Begins a report. It is made in the background, and a fast one is ready in the answer."""
    engine = _engine(context)
    row = (
        engine.start(
            data, context.user.email, key=f"key:{idempotency_key}" if idempotency_key else ""
        )
        or {}
    )
    context.audit(
        "report.create", resource=row["title"], run=str(row["id"]), template=data.template
    )
    if row["status"] == "queued":
        # Rights and view are those of the person at this moment.
        job = context.services.platform.workers.submit(
            engine.work, row["id"], context.services, context.permissions, context.services.ai
        )
        try:
            row = job.result(timeout=8)
            response.status_code = 201
        except TimeoutError:
            row = engine.get(row["id"])
    return row


@router.get("/runs/{run_id}")
def run(context: Reader, run_id: UUID) -> dict[str, Any]:
    return _open(context, run_id)


@router.get("/runs/{run_id}/content")
def content(context: Reader, run_id: UUID) -> dict[str, Any]:
    """The snapshot, and whether it still fits its sum."""
    row = _open(context, run_id)
    engine = _engine(context)
    found = engine.snapshot(run_id)
    engine.note(run_id, context.user.email, "view")
    return {"run": row, **found}


@router.get("/runs/{run_id}/file.{form}")
def download(
    context: Exporter, run_id: UUID, form: Form, language: Language | None = None
) -> Response:
    row, engine = _open(context, run_id), _engine(context)
    sign = context.services.signing.manifest if context.services.signing.is_ready else None
    name, body = engine.render(
        row, form, language or row["language"], reader=context.user.email, sign=sign
    )
    engine.note(run_id, context.user.email, "download", form, language=language or row["language"])
    context.audit("report.download", resource=name, run=str(run_id), bytes=len(body))
    return _file(name, form, body)


@router.post("/runs/{run_id}/cancel")
def cancel(context: Exporter, run_id: UUID) -> dict[str, Any]:
    row = _engine(context).get(run_id)
    if row["made_by"] != context.user.email and "reports:write" not in context.permissions:
        raise ForbiddenError("You can stop only a report that you started.")
    context.audit("report.cancel", resource=str(run_id))
    return _engine(context).cancel(run_id)


class Text(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sentences: list[dict[str, Any]] = Field(min_length=1, max_length=12)


@router.put("/runs/{run_id}/narrative")
def narrative(context: Author, run_id: UUID, data: Text) -> dict[str, Any]:
    _open(context, run_id)
    made = _engine(context).edit_narrative(run_id, data.sentences, context.user.email)
    context.audit("report.narrative", resource=str(run_id), sentences=len(data.sentences))
    return made


@router.post("/runs/{run_id}/review")
def review(context: Approver, run_id: UUID) -> dict[str, Any]:
    row = _open(context, run_id)
    made = _engine(context).review(
        run_id, context.user.email, is_same=context.is_same(row["made_by"])
    )
    context.audit("report.review", resource=row["title"], run=str(run_id))
    return made


@router.post("/runs/{run_id}/approve")
def approve(
    context: Annotated[Context, Depends(require("reports:approve", proof=True))], run_id: UUID
) -> dict[str, Any]:
    row = _open(context, run_id)
    made = _engine(context).approve(
        run_id, context.user.email, is_same=context.is_same(row["made_by"])
    )
    context.audit(
        "report.approve", resource=row["title"], run=str(run_id), revision=row["revision"]
    )
    sent = _schedules(context).deliver(made)
    return {**made, "delivered": sent}


@router.post("/runs/{run_id}/correct", status_code=201)
def correct(context: Exporter, run_id: UUID, data: Correction) -> dict[str, Any]:
    _open(context, run_id)
    engine = _engine(context)
    made = engine.correct(run_id, data, context.user.email)
    if data.read_again:
        made = engine.work(made["id"], context.services, context.permissions, context.services.ai)
    context.audit(
        "report.correct",
        resource=made["title"],
        run=str(made["id"]),
        corrects=str(run_id),
        why=data.why,
    )
    return made


@router.delete("/runs/{run_id}", status_code=204)
def delete(context: Planner, run_id: UUID) -> None:
    row = _open(context, run_id)
    _engine(context).delete(run_id)
    context.audit("report.delete", resource=row["title"], run=str(run_id))


@router.get("/runs/{run_id}/access")
def access(context: Planner, run_id: UUID) -> list[dict[str, Any]]:
    """Who read it, who got a link and who was refused."""
    _open(context, run_id)
    return _engine(context).access(run_id)


# --- links -----------------------------------------------------------------------------------------


@router.get("/runs/{run_id}/links")
def links(context: Sharer, run_id: UUID) -> list[dict[str, Any]]:
    _open(context, run_id)
    return _engine(context).links(run_id)


@router.post("/runs/{run_id}/links", status_code=201)
def share(context: Sharer, run_id: UUID, data: LinkInput) -> dict[str, Any]:
    _open(context, run_id)
    user, permissions = rights_from(
        context.services.pg, context.services.platform.services(context.tenant).db
    )(data.recipient)
    made = _engine(context).share(
        run_id, data, context.user.email, context.permissions, user, permissions
    )
    context.audit(
        "report.share",
        resource=str(run_id),
        recipient=data.recipient,
        form=data.form,
        release=data.release,
        why=data.why,
    )
    return made


@router.delete("/links/{link_id}", status_code=204)
def revoke(context: Sharer, link_id: UUID) -> None:
    row = _engine(context).revoke(link_id, context.user.email)
    context.audit("report.unshare", resource=str(row["run_id"]), recipient=row["recipient"])


@router.get("/mine")
def mine(context: Reader) -> list[dict[str, Any]]:
    """Reports that somebody sent to me and that I can still open."""
    return _engine(context).for_me(context.user.email)


@router.get("/links/{link_id}")
def open_link(context: Reader, link_id: UUID) -> Response:
    engine = _engine(context)
    row = engine.open_link(link_id, context.user.email, context.permissions)
    sign = context.services.signing.manifest if context.services.signing.is_ready else None
    name, body = engine.render(
        row, row["form"], row["language"], reader=context.user.email, sign=sign
    )
    engine.note(row["id"], context.user.email, "download", row["form"], link=str(link_id))
    context.audit("report.download", resource=name, run=str(row["id"]), link=str(link_id))
    return _file(name, row["form"], body)


# --- schedules -------------------------------------------------------------------------------------


@router.get("/schedules")
def schedules(context: Reader) -> list[dict[str, Any]]:
    service, now = _schedules(context), datetime.now(UTC)
    calendar_ = service.engine.designs.calendar()
    found = []
    for record in service.store.all():
        waiting = (
            [s.key for s in slots(record.data, calendar_, now)]
            if record.data.cadence not in ("incident", "threshold")
            else []
        )
        found.append({**record.model_dump(mode="json"), "periods": waiting[-3:]})
    return found


@router.post("/schedules", status_code=201)
def create_schedule(context: Planner, data: ScheduleInput) -> Record[ReportSchedule]:
    made = _schedules(context).save(data, context.user.email, context.permissions)
    context.audit(
        "report.schedule",
        resource=data.name,
        template=data.template,
        cadence=data.cadence,
        recipients=data.recipients,
    )
    return made


@router.put("/schedules/{record_id}")
def update_schedule(
    context: Planner, record_id: UUID, data: ScheduleInput
) -> Record[ReportSchedule]:
    made = _schedules(context).save(data, context.user.email, context.permissions, record_id)
    context.audit(
        "report.schedule", resource=data.name, version=made.version, recipients=data.recipients
    )
    return made


@router.delete("/schedules/{record_id}", status_code=204)
def delete_schedule(context: Planner, record_id: UUID) -> None:
    context.audit(
        "report.unschedule",
        resource=_schedules(context).store.delete(record_id, context.user.email),
    )
