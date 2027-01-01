"""More rights for a time, reviews of access, limits on what people see, and approvals of exports."""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.deps import Context, SignedInDep, require
from app.core.errors import AppError, BadRequestError, EnrollmentError
from app.services.access import (
    Compartment,
    Elevation,
    ElevationInput,
    Engagement,
    ExportPolicy,
    Scope,
    quiet_since,
)
from app.services.store import Record, RecordName, Store
from app.services.users import UserUpdate

router = APIRouter(prefix="/access", tags=["access"])
Admin = Annotated[Context, Depends(require("users:manage"))]
Change = Annotated[Context, Depends(require("users:manage", proof=True))]


def _changed(context: Context) -> None:
    context.services.platform.sign_in.forget()
    context.services.sight.changed()


# --- more rights for a time ----------------------------------------------------------------------


def own(context: Annotated[Context, Depends(require("views:write"))], who: SignedInDep) -> Context:
    """Everybody who signed in. Tokens are not people."""
    if who.method == "token":
        raise BadRequestError("Only people can ask for rights.")
    if who.must_enroll:
        raise EnrollmentError("Set up a second factor first.")
    return context


Person = Annotated[Context, Depends(own)]


@router.get("/elevations/mine")
def my_elevations(context: Person) -> list[Elevation]:
    return context.services.access.elevations(context.user.id)


@router.post("/elevations", status_code=201)
def ask_for_rights(context: Person, data: ElevationInput) -> Elevation:
    made = context.services.access.request(data, context.user, context.permissions)
    context.audit("elevation.ask", resource=str(made.id), permissions=made.permissions,
                  ticket=made.ticket, minutes=made.minutes, reason=made.reason)  # fmt: skip
    return made


@router.post("/elevations/{elevation_id}/give-back")
def give_back(context: Person, elevation_id: UUID) -> Elevation:
    ended = context.services.access.end(elevation_id, context.user.email, context.user.id)
    context.services.platform.sign_in.forget()
    context.audit("elevation.end", resource=str(elevation_id))
    return ended


@router.get("/elevations")
def all_elevations(context: Admin) -> list[Elevation]:
    return context.services.access.elevations()


class Approve(BaseModel):
    approve: bool


@router.post("/elevations/{elevation_id}/decision")
def decide_elevation(context: Change, elevation_id: UUID, data: Approve) -> Elevation:
    try:
        found = context.services.access.decide(
            elevation_id, context.user, context.permissions, approve=data.approve)  # fmt: skip
    except AppError as exc:
        context.audit(
            "elevation.decide", resource=str(elevation_id), outcome="denied", error=exc.message
        )
        raise
    context.services.platform.sign_in.forget()
    context.audit("elevation.decide", resource=str(elevation_id), person=found.email,
                  permissions=found.permissions, approved=data.approve,
                  until=found.ends_at.isoformat() if found.ends_at else "")  # fmt: skip
    return found


@router.post("/elevations/{elevation_id}/end")
def end_elevation(context: Admin, elevation_id: UUID) -> Elevation:
    ended = context.services.access.end(elevation_id, context.user.email)
    context.services.platform.sign_in.forget()
    context.audit("elevation.end", resource=str(elevation_id), person=ended.email)
    return ended


class Note(BaseModel):
    note: str = Field(min_length=3, max_length=2000)


@router.post("/elevations/{elevation_id}/review")
def review_elevation(context: Admin, elevation_id: UUID, data: Note) -> Elevation:
    found = context.services.access.review(elevation_id, context.user, data.note)
    context.audit("elevation.review", resource=str(elevation_id), person=found.email)
    return found


@router.get("/elevations/{elevation_id}/activity")
def elevation_activity(context: Admin, elevation_id: UUID) -> list[dict[str, Any]]:
    """What the person did while the rights were active, for the review."""
    found = context.services.access.elevation(elevation_id)
    if not found.decided_at or not found.ends_at:
        return []
    return context.services.audit.of_person(found.email, found.decided_at, found.ends_at)


# --- persons -------------------------------------------------------------------------------------


class Link(BaseModel):
    user_id: UUID
    person: str = Field(default="", max_length=120)


@router.get("/persons")
def persons(context: Admin) -> dict[str, str]:
    return context.services.access.links()


@router.put("/persons", status_code=204)
def link_person(context: Change, data: Link) -> None:
    """Says that an account belongs to somebody who has others too."""
    user = context.services.users.by_id(data.user_id)
    if user.tenant != context.tenant:
        raise BadRequestError("This user does not exist.")
    context.services.access.link(data.user_id, data.person.strip(), context.user.email)
    context.audit("user.person", resource=user.email, person=data.person)


# --- reviews -------------------------------------------------------------------------------------


class ReviewInput(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    days: int = Field(default=14, ge=1, le=90)


@router.get("/reviews")
def reviews(context: Admin) -> list[dict[str, Any]]:
    return context.services.access.reviews()


@router.post("/reviews", status_code=201)
def start_review(context: Change, data: ReviewInput) -> dict[str, UUID]:
    """Every active account and token, with what they can do and when they were last used."""
    services, sign_in = context.services, context.services.platform.sign_in
    seen = sign_in.last_sign_ins(context.tenant)
    factors = sign_in.with_factor(context.tenant)
    accounts = [{"id": u.id, "subject": u.email, "role": u.role, "facts": {
        "name": u.display_name, "permissions": sorted(services.users.permissions(u)),
        "last_sign_in": seen[u.id].isoformat() if u.id in seen else None,
        "unused": quiet_since(seen.get(u.id), u.created_at),
        "second_factor": u.id in factors, "created_at": u.created_at.isoformat(),
    }} for u in services.users.all(context.tenant) if u.is_active]  # fmt: skip
    tokens = [{"id": t.id, "subject": t.name, "role": "token", "facts": {
        "owner": t.owner or t.created_by, "purpose": t.purpose, "permissions": t.permissions,
        "last_used": t.last_used.isoformat() if t.last_used else None,
        "unused": quiet_since(t.last_used, t.created_at), "expires_at": t.expires_at.isoformat(),
    }} for t in sign_in.tokens(context.tenant) if t.revoked_at is None]  # fmt: skip
    made = services.access.start_review(data.title, data.days, accounts, tokens, context.user.email)
    context.audit(
        "access_review.start", resource=data.title, accounts=len(accounts), tokens=len(tokens)
    )
    return {"id": made}


@router.get("/reviews/{review_id}")
def review_items(context: Admin, review_id: UUID) -> list[dict[str, Any]]:
    return context.services.access.items(review_id)


class ItemDecision(BaseModel):
    decision: Literal["keep", "remove"]
    note: str = Field(default="", max_length=1000)


@router.post("/reviews/items/{item_id}", status_code=204)
def decide_item(context: Change, item_id: UUID, data: ItemDecision) -> None:
    """ "remove" turns the account off or revokes the token at once."""
    services = context.services
    item = services.access.decide_item(item_id, context.user, data.decision, data.note)
    if data.decision == "remove":
        if item["kind"] == "token":
            services.platform.sign_in.revoke_token(context.tenant, item["subject_id"])
        else:
            services.users.update(item["subject_id"], UserUpdate(is_active=False), context.tenant,
                                  context.permissions)  # fmt: skip
            services.platform.sign_in.end(context.tenant, item["subject_id"])
        services.access.item_done(item_id)
    context.audit(
        "access_review.decide", resource=item["subject"], decision=data.decision, note=data.note
    )


@router.post("/reviews/{review_id}/close", status_code=204)
def close_review(context: Change, review_id: UUID) -> None:
    context.services.access.close_review(review_id, context.user.email)
    context.audit("access_review.close", resource=str(review_id))


# --- scopes, compartments, engagements -----------------------------------------------------------


class ScopeInput(Scope):
    name: RecordName


class CompartmentInput(Compartment):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 _-]{0,59}$")


class EngagementInput(Engagement):
    name: RecordName


def _engagements(context: Context) -> Store[Engagement]:
    return Store(context.services.pg, "engagement", Engagement, "engagement")


@router.get("/scopes")
def scopes(context: Admin) -> list[Record[Scope]]:
    return context.services.sight.scopes.all()


@router.post("/scopes", status_code=201)
def create_scope(context: Change, data: ScopeInput) -> Record[Scope]:
    made = context.services.sight.scopes.create(
        data.name, Scope(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    _changed(context)
    context.audit("scope.create", resource=data.name, scope=made.data.model_dump())
    return made


@router.put("/scopes/{scope_id}")
def update_scope(context: Change, scope_id: UUID, data: ScopeInput) -> Record[Scope]:
    made = context.services.sight.scopes.update(
        scope_id, data.name, Scope(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    _changed(context)
    context.audit("scope.update", resource=data.name, scope=made.data.model_dump())
    return made


@router.delete("/scopes/{scope_id}", status_code=204)
def delete_scope(context: Change, scope_id: UUID) -> None:
    name = context.services.sight.scopes.delete(scope_id, context.user.email)
    _changed(context)
    context.audit("scope.delete", resource=name)


@router.get("/compartments")
def compartments(
    context: Annotated[Context, Depends(require("cases:read"))]
) -> list[dict[str, Any]]:  # fmt: skip
    """The names, for the choice in a case. Members are for administrators and for members."""
    may_see = "users:manage" in context.permissions
    return [{"id": r.id, "name": r.name, "is_member": r.name not in context.view.compartments,
             "members": r.data.members if may_see else [], "description": r.data.description}
            for r in context.services.sight.compartments.all()
            if may_see or r.name not in context.view.compartments]  # fmt: skip


@router.post("/compartments", status_code=201)
def create_compartment(context: Change, data: CompartmentInput) -> Record[Compartment]:
    made = context.services.sight.compartments.create(
        data.name, Compartment(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    _changed(context)
    context.audit("compartment.create", resource=data.name, members=made.data.members)
    return made


@router.put("/compartments/{record_id}")
def update_compartment(
    context: Change, record_id: UUID, data: CompartmentInput
) -> Record[Compartment]:
    store = context.services.sight.compartments
    if store.get(record_id).name != data.name:
        raise BadRequestError("Cases use the name, so it cannot change.")
    made = store.update(record_id, data.name, Compartment(**data.model_dump(exclude={"name"})),
                        context.user.email)  # fmt: skip
    _changed(context)
    context.audit("compartment.update", resource=data.name, members=made.data.members)
    return made


@router.get("/engagements")
def read_engagements(context: Admin) -> list[Record[Engagement]]:
    return _engagements(context).all()


@router.post("/engagements", status_code=201)
def create_engagement(context: Change, data: EngagementInput) -> Record[Engagement]:
    """Lets auditors read the evidence of a period. Their account needs the role "auditor"."""
    if not data.period_start < data.period_end:
        raise BadRequestError("The period ends before it begins.")
    made = _engagements(context).create(
        data.name, Engagement(**data.model_dump(exclude={"name"})), context.user.email)  # fmt: skip
    _changed(context)
    context.audit("engagement.create", resource=data.name, auditors=made.data.auditors,
                  until=made.data.access_until.isoformat())  # fmt: skip
    return made


@router.delete("/engagements/{record_id}", status_code=204)
def end_engagement(context: Change, record_id: UUID) -> None:
    name = _engagements(context).delete(record_id, context.user.email)
    _changed(context)
    context.audit("engagement.end", resource=name)


# --- exports -------------------------------------------------------------------------------------


@router.get("/exports")
def export_requests(context: Admin) -> dict[str, Any]:
    return {"policy": context.services.exports.policy(), "requests": context.services.exports.all()}


@router.put("/exports/policy")
def save_export_policy(context: Change, data: ExportPolicy) -> ExportPolicy:
    saved = context.services.exports.save(data, context.user.email)
    context.audit("export.policy", resource="logs", **saved.model_dump())
    return saved


@router.post("/exports/{request_id}/decision")
def decide_export(context: Change, request_id: UUID, data: Approve) -> dict[str, Any]:
    wanted = next((r for r in context.services.exports.all() if r["id"] == request_id), None)
    asker = context.services.users.by_email(wanted["requested_by"]) if wanted else None
    is_same = bool(asker and context.services.access.same_person(asker.id, context.user.id))
    found = context.services.exports.decide(
        request_id, context.user, approve=data.approve, is_same=is_same
    )
    context.audit("export.decide", resource=str(request_id), person=found["requested_by"],
                  approved=data.approve, records=found["records"])  # fmt: skip
    return found
