from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse

from app.api.deps import Context, require
from app.services.csv_export import csv_response
from app.services.explorer import EventPage, EventQuery

router = APIRouter(prefix="/events", tags=["event explorer"])


@router.post("/search")
def search(
    context: Annotated[Context, Depends(require("events:read"))], query: EventQuery
) -> EventPage:
    """POST, because filters can hold user ids that should not end up in URLs and logs."""
    return context.services.explorer.page(query)


@router.post("/export")
def export(
    context: Annotated[Context, Depends(require("exports:read"))], query: EventQuery
) -> StreamingResponse:
    limit = context.services.settings.export_max_rows
    columns, rows = context.services.explorer.export(query, limit)
    context.audit("export.events", max_rows=limit, query=query.model_dump(mode="json"))
    return csv_response("events.csv", columns, rows)


@router.get("/{event_id}")
def get_event(
    context: Annotated[Context, Depends(require("events:read"))], event_id: UUID,
    timestamp: datetime | None = None,
) -> dict[str, Any]:  # fmt: skip
    event = context.services.explorer.get(event_id, timestamp)
    context.audit("event.view", resource=str(event_id))
    return event
