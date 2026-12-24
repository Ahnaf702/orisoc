import json
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.api.deps import Context, require
from app.core.errors import ForbiddenError
from app.services.csv_export import csv_response
from app.services.dashboards import Breakdown, Overview, TimeSeries
from app.services.saved_views import SavedView, SavedViewInput
from app.services.semantic import (
    DIMENSIONS,
    METRICS,
    Dimension,
    Filters,
    FilterValue,
    Interval,
    Metric,
    TimeRange,
)

router = APIRouter(tags=["dashboards"])
Reader = Annotated[Context, Depends(require("dashboards:read"))]
ViewWriter = Annotated[Context, Depends(require("views:write"))]
Values = Annotated[list[FilterValue] | None, Query(max_length=50)]
Format = Literal["json", "csv"]


def query_range(start: datetime, end: datetime) -> TimeRange:
    try:
        return TimeRange(start=start, end=end)
    except ValidationError as exc:
        raise RequestValidationError(
            [{**e, "loc": ("query", *e["loc"])} for e in exc.errors(include_url=False)]
        ) from exc


def query_filters(
    event_name: Values = None, category: Values = None, source: Values = None,
    country: Values = None, platform: Values = None, plan: Values = None,
    product: Values = None, endpoint: Values = None, environment: Values = None,
    status: Values = None,
) -> Filters:  # fmt: skip
    return Filters(
        event_name=event_name or [], category=category or [], source=source or [],
        country=country or [], platform=platform or [], plan=plan or [], product=product or [],
        endpoint=endpoint or [], environment=environment or [], status=status or [],
    )  # fmt: skip


RangeDep = Annotated[TimeRange, Depends(query_range)]
FiltersDep = Annotated[Filters, Depends(query_filters)]


def require_export(context: Context) -> None:
    if "exports:read" not in context.user.permissions:
        raise ForbiddenError("Your role does not allow exports.")


@router.get("/meta")
def meta(context: Reader) -> dict[str, Any]:
    """Metrics, dimensions and current filter values, for building menus."""
    return {
        "metrics": [
            {"name": name, "label": m.label, "unit": m.unit} for name, m in METRICS.items()
        ],
        "dimensions": [{"name": name, "label": label} for name, label in DIMENSIONS.items()],
        "values": context.services.dashboards.dimension_values(),
    }


@router.get("/dashboard/overview")
def overview(context: Reader, time_range: RangeDep, filters: FiltersDep) -> Overview:
    return context.services.dashboards.overview(time_range, filters)


@router.get("/dashboard/timeseries", response_model=TimeSeries)
def timeseries(
    context: Reader, time_range: RangeDep, filters: FiltersDep, metric: Metric,
    group_by: Dimension | None = None, interval: Interval | None = None,
    top: Annotated[int, Query(ge=1, le=8)] = 5, format: Format = "json",
) -> Any:  # fmt: skip
    if format == "csv":
        require_export(context)
    data = context.services.dashboards.timeseries(
        metric, time_range, filters, group_by=group_by, interval=interval, top=top
    )
    if format == "json":
        return data
    context.audit("export.timeseries", resource=metric, group_by=group_by, filters=filters.active())
    names = [s.name for s in data.series]
    rows = ([b, *(s.values[i] for s in data.series)] for i, b in enumerate(data.buckets))
    return csv_response(f"{metric}-by-{data.interval}.csv", ["time_utc", *names], rows)


@router.get("/dashboard/breakdown", response_model=Breakdown)
def breakdown(
    context: Reader, time_range: RangeDep, filters: FiltersDep, metric: Metric,
    dimension: Dimension, limit: Annotated[int, Query(ge=1, le=100)] = 10,
    format: Format = "json",
) -> Any:  # fmt: skip
    if format == "csv":
        require_export(context)
    data = context.services.dashboards.breakdown(
        metric, dimension, time_range, filters, limit=limit
    )
    if format == "json":
        return data
    context.audit("export.breakdown", resource=f"{metric}/{dimension}", filters=filters.active())
    rows = ([r.value, r.metric_value, r.events] for r in data.rows)
    return csv_response(f"{metric}-by-{dimension}.csv", [dimension, metric, "events"], rows)


@router.get("/views")
def list_views(context: Reader) -> list[SavedView]:
    return context.services.views.visible_to(context.user.id, context.is_admin)


@router.post("/views", status_code=201)
def create_view(context: ViewWriter, data: SavedViewInput) -> SavedView:
    view = context.services.views.create(data, context.user.id, context.user.display_name)
    context.audit("view.create", resource=str(view.id), name=view.name, shared=view.shared)
    return view


@router.put("/views/{view_id}")
def update_view(context: ViewWriter, view_id: UUID, data: SavedViewInput) -> SavedView:
    view = context.services.views.update(view_id, data, context.user.id, context.is_admin)
    context.audit("view.update", resource=str(view.id), name=view.name, shared=view.shared,
                  config=json.loads(view.config.model_dump_json()))  # fmt: skip
    return view


@router.delete("/views/{view_id}", status_code=204)
def delete_view(context: ViewWriter, view_id: UUID) -> None:
    context.services.views.delete(view_id, context.user.id, context.is_admin)
    context.audit("view.delete", resource=str(view_id))
