"""Lists, places of networks, and the completeness of payment sources."""

from datetime import date, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app.api.deps import Context, require
from app.services.store import Change
from app.siem.completeness import Claim, PlanInput, summary
from app.siem.lists import Entry, EntryInput, ListInput

router = APIRouter(tags=["banking"])
Reader = Annotated[Context, Depends(require("sources:read"))]
Writer = Annotated[Context, Depends(require("sources:write"))]
RuleReader = Annotated[Context, Depends(require("detections:read"))]
RuleWriter = Annotated[Context, Depends(require("detections:write"))]


# --- lists ---------------------------------------------------------------------------------------


@router.get("/lists")
def read_lists(context: RuleReader) -> list[dict[str, Any]]:
    return context.services.lists.all()


@router.post("/lists", status_code=201)
def create_list(context: RuleWriter, data: ListInput) -> dict[str, Any]:
    made = context.services.lists.save(data, context.user.email)
    context.audit("list.create", resource=data.name)
    found: dict[str, Any] = made.model_dump()
    return found


@router.put("/lists/{list_id}")
def update_list(context: RuleWriter, list_id: UUID, data: ListInput) -> dict[str, Any]:
    made = context.services.lists.save(data, context.user.email, list_id)
    context.audit("list.update", resource=data.name)
    found: dict[str, Any] = made.model_dump()
    return found


@router.delete("/lists/{list_id}", status_code=204)
def delete_list(context: RuleWriter, list_id: UUID) -> None:
    name = context.services.lists.store.delete(list_id, context.user.email)
    context.audit("list.delete", resource=name)


@router.get("/lists/{list_id}/history")
def list_history(context: RuleReader, list_id: UUID) -> list[Change]:
    return context.services.lists.store.history(list_id)


@router.get("/lists/{name}/entries")
def read_entries(
    context: RuleReader, name: str, at: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=10_000)] = 1000,
) -> list[Entry]:  # fmt: skip
    return context.services.lists.entries(name, at=at, limit=limit)


@router.post("/lists/{name}/entries")
def add_entries(context: RuleWriter, name: str, data: EntryInput) -> dict[str, int]:
    count = context.services.lists.add(
        name, data.values, origin=context.user.email, note=data.note, hours=data.hours)  # fmt: skip
    context.audit("list.add", resource=name, entries=count)
    return {"added": count}


class Values(BaseModel):
    values: list[str] = Field(min_length=1, max_length=10_000)


@router.post("/lists/{name}/entries/remove")
def remove_entries(context: RuleWriter, name: str, data: Values) -> dict[str, int]:
    count = context.services.lists.remove(name, data.values, context.user.email)
    context.audit("list.remove", resource=name, entries=count)
    return {"removed": count}


# --- places --------------------------------------------------------------------------------------


@router.get("/places")
def read_places(context: Reader) -> dict[str, Any]:
    return context.services.travel.places()


class PlacesInput(BaseModel):
    csv: str = Field(min_length=10, max_length=60_000_000)
    replace: bool = False


@router.post("/places")
def load_places(context: Writer, data: PlacesInput) -> dict[str, int]:
    count = context.services.travel.load(data.csv, replace=data.replace)
    context.audit("places.load", resource="networks", networks=count, replaced=data.replace)
    return {"networks": count}


# --- completeness --------------------------------------------------------------------------------


@router.get("/completeness")
def read_completeness(
    context: Reader, source: str = "", days: Annotated[int, Query(ge=1, le=90)] = 14
) -> dict[str, Any]:
    results = context.services.completeness.results(source, days)
    return {"plans": context.services.completeness.plans.all(), "results": results,
            "summary": summary(results)}  # fmt: skip


@router.put("/completeness/plans")
def save_plan(context: Writer, data: PlanInput) -> dict[str, Any]:
    saved = context.services.completeness.save_plan(data, context.user.email)
    context.audit("completeness.plan", resource=data.source)
    found: dict[str, Any] = saved.model_dump()
    return found


@router.delete("/completeness/plans/{plan_id}", status_code=204)
def delete_plan(context: Writer, plan_id: UUID) -> None:
    name = context.services.completeness.delete_plan(plan_id, context.user.email)
    context.audit("completeness.plan_delete", resource=name)


@router.post("/completeness/claims", status_code=201)
def add_claim(context: Writer, data: Claim) -> None:
    """Totals of a day or a batch, from a program of the bank or typed from a report."""
    context.services.completeness.claim(data, context.user.email)
    context.audit("completeness.claim", resource=data.source, day=str(data.business_date),
                  batch=data.batch)  # fmt: skip


class DayInput(BaseModel):
    source: str = Field(min_length=1, max_length=120)
    business_date: date


@router.post("/completeness/check")
def check_day(context: Writer, data: DayInput) -> list[dict[str, Any]]:
    return context.services.completeness.check_day(data.source, data.business_date)


class Explanation(DayInput):
    batch: str = Field(default="", max_length=120)
    text: str = Field(min_length=5, max_length=1000)


@router.post("/completeness/explain", status_code=204)
def explain(context: Writer, data: Explanation) -> None:
    context.services.completeness.explain(
        data.source, data.business_date, data.batch, data.text, context.user.email)  # fmt: skip
    context.audit("completeness.explain", resource=data.source, day=str(data.business_date),
                  batch=data.batch)  # fmt: skip
