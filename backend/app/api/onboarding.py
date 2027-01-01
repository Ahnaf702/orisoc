"""New log sources step by step, and work that takes longer."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.services.jobs import JobService, SearchJob
from app.services.semantic import TimeRange
from app.services.store import Change, Record
from app.siem.onboarding import WATCHED, CheckInput, Onboarding, OnboardingService
from app.siem.sources import SourceInput

router = APIRouter(tags=["onboarding"])
Reader = Annotated[Context, Depends(require("sources:read"))]
Writer = Annotated[Context, Depends(require("sources:write"))]
Searcher = Annotated[Context, Depends(require("logs:read"))]


def _service(context: Context) -> OnboardingService:
    return OnboardingService(context.services)


@router.get("/onboarding")
def sources_on_their_way(context: Reader) -> dict[str, Any]:
    return {"items": _service(context).store.all(), "fields": WATCHED}


@router.post("/onboarding/check")
def check(context: Reader, data: CheckInput) -> dict[str, Any]:
    """Looks at samples. Nothing of them is kept, and nothing reaches the logs or the rules."""
    return _service(context).check(data)


class Begin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    settings: SourceInput
    source_id: UUID | None = None  # a source that is there already and changes


@router.post("/onboarding", status_code=201)
def begin(context: Writer, data: Begin) -> Record[Onboarding]:
    made = _service(context).begin(data.settings, context.user.email, data.source_id)
    context.audit("onboarding.begin", resource=data.settings.name)
    return made


@router.post("/onboarding/{record_id}/check")
def keep_check(context: Writer, record_id: UUID, data: CheckInput) -> Record[Onboarding]:
    made = _service(context).keep_check(record_id, data, context.user.email)
    context.audit(
        "onboarding.check",
        resource=made.name,
        sample_sha256=made.data.sample_sha256,
        is_ready=made.data.result["is_ready"],
    )
    return made


class Promotion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accepted: str = Field(default="", max_length=1000)


@router.post("/onboarding/{record_id}/promote")
def promote(context: Writer, record_id: UUID, data: Promotion) -> dict[str, Any]:
    """The key of an HTTP source is in this answer only."""
    made, key = _service(context).promote(record_id, data.accepted, context.user.email)
    context.audit(
        "onboarding.promote",
        resource=made.name,
        source=str(made.data.source_id),
        accepted=data.accepted,
    )
    return {"record": made, "key": key}


@router.get("/onboarding/{record_id}")
def watch(context: Reader, record_id: UUID) -> dict[str, Any]:
    return _service(context).watch(record_id)


class Why(BaseModel):
    model_config = ConfigDict(extra="forbid")
    why: str = Field(min_length=5, max_length=1000)


@router.post("/onboarding/{record_id}/roll-back")
def roll_back(context: Writer, record_id: UUID, data: Why) -> Record[Onboarding]:
    made = _service(context).roll_back(record_id, data.why, context.user.email)
    context.audit("onboarding.roll_back", resource=made.name, why=data.why)
    return made


@router.get("/onboarding/{record_id}/history")
def history(context: Reader, record_id: UUID) -> list[Change]:
    return _service(context).store.history(record_id)


# --- jobs ------------------------------------------------------------------------------------------


@router.get("/jobs")
def jobs(context: Searcher) -> list[dict[str, Any]]:
    return JobService(context.services.pg).mine(context.user.email)


@router.post("/jobs", status_code=202)
def start_job(
    context: Searcher,
    data: SearchJob,
    response: Response,
    idempotency_key: Annotated[str, Header(max_length=100)] = "",
) -> dict[str, Any]:
    """Begins a long search. With the same key, the first one is given back."""
    service, logs = JobService(context.services.pg), context.services.logs

    def extent(query: str, period: TimeRange) -> tuple[int, Any, Any]:
        where, params = logs.where(query, period)
        row = logs.db.query(
            f"SELECT count(), min(e.timestamp), max(e.timestamp) FROM {logs.table} WHERE {where}",
            params,
        ).rows[0]
        return int(row[0]), row[1], row[2]

    job, is_new = service.start(data, context.user.email, idempotency_key)
    response.headers["Location"] = f"/api/v1/jobs/{job['id']}"
    if is_new:
        context.audit(
            "job.start", resource=data.title, query=data.query, days=(data.end - data.start).days
        )
        context.services.platform.workers.submit(service.work, job["id"], data, extent)
    return job


@router.get("/jobs/{job_id}")
def job(context: Searcher, job_id: UUID) -> dict[str, Any]:
    return JobService(context.services.pg).get(job_id, context.user.email)


@router.post("/jobs/{job_id}/cancel")
def cancel_job(context: Searcher, job_id: UUID) -> dict[str, Any]:
    made = JobService(context.services.pg).cancel(job_id, context.user.email)
    context.audit("job.cancel", resource=made["title"])
    return made
