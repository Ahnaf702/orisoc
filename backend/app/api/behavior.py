from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require

router = APIRouter(prefix="/behavior", tags=["behavior"])
Reader = Annotated[Context, Depends(require("behavior:read"))]
Kind = Literal["", "user", "host", "address"]
Days = Annotated[int, Query(ge=1, le=90)]


@router.get("/entities")
def entities(context: Reader, kind: Kind = "", days: Days = 7) -> list[dict[str, Any]]:
    """Users, hosts and addresses with the highest risk, and why."""
    return context.services.behavior.entities(kind, days)


@router.get("/anomalies")
def anomalies(
    context: Reader, kind: Kind = "", entity: Annotated[str, Query(max_length=253)] = "",
    days: Days = 7,
) -> list[dict[str, Any]]:  # fmt: skip
    return context.services.behavior.anomalies(kind, entity, days)


@router.get("/profile")
def profile(
    context: Reader, kind: Literal["user", "host", "address"],
    entity: Annotated[str, Query(min_length=1, max_length=253)], days: Days = 30,
) -> dict[str, Any]:  # fmt: skip
    """What this entity did on each day, next to what was found unusual."""
    return context.services.behavior.profile(kind, entity.lower(), days)


@router.post("/analyze")
def analyze(context: Annotated[Context, Depends(require("detections:write"))]) -> dict[str, int]:
    """Run the analysis now instead of waiting for the next hour."""
    created = context.services.behavior.analyze()
    context.audit("behavior.analyze", alerts=len(created))
    return {"alerts": len(created)}
