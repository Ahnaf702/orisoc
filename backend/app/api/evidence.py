"""Legal holds, the log of custody, keys for signatures, and archives."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app import __version__
from app.api.deps import Context, require
from app.services.store import Record, RecordName
from app.siem.holds import ArchiveTarget, Hold, HoldInput, Verdict

router = APIRouter(prefix="/evidence", tags=["evidence"])
Reader = Annotated[Context, Depends(require("audit:read"))]
Keeper = Annotated[Context, Depends(require("users:manage", proof=True))]
Platform = Annotated[Context, Depends(require("tenants:manage", proof=True))]


@router.get("/holds")
def holds(context: Reader) -> list[Hold]:
    return context.services.holds.all()


@router.post("/holds", status_code=201)
def create_hold(context: Keeper, data: HoldInput) -> Hold:
    made = context.services.holds.create(data, context.user.email)
    context.audit("hold.create", resource=made.name, reference=made.reference, events=made.events)
    return made


@router.get("/holds/{hold_id}/events")
def held_events(
    context: Reader, hold_id: UUID, limit: Annotated[int, Query(ge=1, le=5000)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict[str, Any]]:  # fmt: skip
    """Also those whose retention in the log is over."""
    found = context.services.holds.events(hold_id, limit, offset)
    context.audit("hold.read", resource=str(hold_id), events=len(found))
    return found


@router.post("/holds/{hold_id}/verify")
def verify_hold(context: Reader, hold_id: UUID) -> Verdict:
    found = context.services.holds.verify(hold_id, context.user.email)
    context.audit(
        "hold.verify", resource=str(hold_id), outcome="success" if found.is_intact else "failure"
    )
    return found


class Why(BaseModel):
    why: str = Field(min_length=10, max_length=2000)


@router.post("/holds/{hold_id}/release")
def ask_release(context: Keeper, hold_id: UUID, data: Why) -> Hold:
    found = context.services.holds.ask_release(hold_id, data.why, context.user.email)
    context.audit("hold.release_ask", resource=found.name, why=data.why)
    return found


class Approve(BaseModel):
    approve: bool


@router.post("/holds/{hold_id}/release/decision")
def decide_release(context: Keeper, hold_id: UUID, data: Approve) -> Hold:
    services = context.services
    asker = services.users.by_email(services.holds.get(hold_id).release_by)
    is_same = bool(asker and services.access.same_person(asker.id, context.user.id))
    found = services.holds.decide_release(
        hold_id, context.user.email, approve=data.approve, is_same=is_same)  # fmt: skip
    context.audit("hold.release", resource=found.name, approved=data.approve)
    return found


@router.get("/custody")
def custody(context: Reader, subject: Annotated[str, Query(max_length=200)] = "") -> dict[str, Any]:
    log = context.services.holds.custody
    is_intact, entries, broken_at = log.verify()
    return {
        "is_intact": is_intact,
        "entries": entries,
        "broken_at": broken_at,
        "log": log.entries(subject),
    }


@router.get("/keys")
def keys(context: Reader) -> list[dict[str, Any]]:
    """The public keys. Whoever checks a package takes the key from here, not from the package."""
    return context.services.signing.keys()


@router.post("/keys", status_code=201)
def new_key(context: Keeper) -> dict[str, Any]:
    name, _ = context.services.signing.new_key()
    context.audit("evidence.new_key", resource=name)
    return context.services.signing.key(name)


class TargetInput(ArchiveTarget):
    name: RecordName


@router.get("/archives")
def archives(context: Reader) -> dict[str, Any]:
    return {
        "targets": context.services.archives.targets.all(),
        "archives": context.services.archives.all(),
    }


@router.post("/archives/targets", status_code=201)
def create_target(context: Platform, data: TargetInput) -> Record[ArchiveTarget]:
    made = context.services.archives.targets.create(
        data.name, ArchiveTarget(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    context.audit(
        "archive.target", resource=data.name, endpoint=data.endpoint, is_enabled=data.is_enabled
    )
    return made


@router.put("/archives/targets/{target_id}")
def update_target(context: Platform, target_id: UUID, data: TargetInput) -> Record[ArchiveTarget]:
    made = context.services.archives.targets.update(
        target_id, data.name, ArchiveTarget(**data.model_dump(exclude={"name"})),
        context.user.email)  # fmt: skip
    context.audit(
        "archive.target", resource=data.name, endpoint=data.endpoint, is_enabled=data.is_enabled
    )
    return made


class ArchiveCase(BaseModel):
    target_id: UUID
    redact: bool = False


@router.post("/archives/cases/{case_id}", status_code=201)
def archive_case(context: Keeper, case_id: UUID, data: ArchiveCase) -> dict[str, Any]:
    """Makes the package of a case, signs it, and puts it into an archive."""
    services = context.services
    content, summary = services.packages.build(
        case_id, context.user.email, redact=data.redact,
        levels=services.service_levels.of_case(case_id))  # fmt: skip
    made = services.archives.store(data.target_id, f"case:{case_id}", f"case-{summary['number']}.zip",
                                   content, context.user.email)  # fmt: skip
    context.audit("archive.store", resource=f"#{summary['number']}", object=made["object"],
                  locked=made["is_locked"])  # fmt: skip
    return made


@router.post("/archives/{archive_id}/verify")
def verify_archive(context: Reader, archive_id: UUID) -> dict[str, Any]:
    found = context.services.archives.verify(archive_id, context.user.email)
    context.audit("archive.verify", resource=str(archive_id), verdict=found["verdict"])
    return found


# --- drift ---------------------------------------------------------------------------------------


@router.get("/drift")
def drift(context: Reader) -> dict[str, Any]:
    """What differs from the settings that somebody accepted."""
    found = context.services.drift.store.named("current")
    if found is None:
        return {"version": __version__, "baseline": None, "differences": []}
    return {"version": __version__,
            "baseline": {"taken_at": found.data.taken_at, "by": found.updated_by, "note": found.data.note},
            "differences": context.services.drift.differences()}  # fmt: skip


class Accept(BaseModel):
    note: str = Field(min_length=5, max_length=1000)


@router.post("/drift/baseline", status_code=204)
def accept_baseline(context: Keeper, data: Accept) -> None:
    context.services.drift.accept(data.note, context.user.email)
    context.audit("drift.accept", resource="settings", note=data.note)
