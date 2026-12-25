from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.core.errors import BadRequestError
from app.siem.alerts import Alert, AlertDetail, AlertPage, AlertSort, AlertUpdate, Status
from app.siem.detector import enrich
from app.siem.summary import Summary

router = APIRouter(prefix="/alerts", tags=["alerts"])
Reader = Annotated[Context, Depends(require("alerts:read"))]
Writer = Annotated[Context, Depends(require("alerts:write"))]


@router.get("")
def list_alerts(
    context: Reader,
    status: Annotated[list[Status] | None, Query()] = None,
    severity: Annotated[list[str] | None, Query(max_length=5)] = None,
    assignee: Annotated[str, Query(max_length=254)] = "",
    search: Annotated[str, Query(max_length=200)] = "",
    start: datetime | None = None,
    end: datetime | None = None,
    sort: AlertSort = "recent",
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> AlertPage:
    return context.services.alerts.page(
        page=page, page_size=page_size, status=list(status) if status else None, severity=severity,
        assignee=assignee, search=search, start=start, end=end,
        sort=sort,
    )  # fmt: skip


@router.get("/people")
def people(context: Reader) -> list[dict[str, Any]]:
    """Users who can work on alerts, for the assignee menu."""
    return _people(context)


def _people(context: Context) -> list[dict[str, Any]]:
    return [
        {"email": u.email, "name": u.display_name}
        for u in context.services.users.all(context.tenant)
        if u.is_active and "alerts:write" in context.services.users.permissions(u)
    ]


@router.get("/{alert_id}")
def get_alert(context: Reader, alert_id: UUID) -> AlertDetail:
    return context.services.alerts.detail(alert_id)


@router.patch("/{alert_id}")
def update_alert(context: Writer, alert_id: UUID, change: AlertUpdate) -> Alert:
    if change.assignee and change.assignee not in {p["email"] for p in _people(context)}:
        raise BadRequestError("This person does not exist or cannot work on alerts.")
    alert = context.services.alerts.update(alert_id, change, context.user.email)
    context.audit("alert.update", resource=str(alert_id), title=alert.title, status=change.status,
                  assignee=change.assignee, note=bool(change.note))  # fmt: skip
    return alert


@router.post("/{alert_id}/enrich")
def enrich_alert(context: Writer, alert_id: UUID) -> AlertDetail:
    """Look up the addresses, domains and hashes of this alert."""
    services = context.services
    alert = services.alerts.get(alert_id)
    count = enrich(alert, services.intel, services.alerts, context.user.email)
    context.audit("alert.enrich", resource=str(alert_id), answers=count)
    return services.alerts.detail(alert_id)


@router.post("/{alert_id}/summary")
def summarize_alert(context: Writer, alert_id: UUID) -> Summary:
    """Write a summary, together with the queries and results that it is based on."""
    services = context.services
    summary = services.summarizer.summarize(services.alerts.get(alert_id), context.user.email)
    context.audit("alert.summary", resource=str(alert_id), written_by=summary.written_by)
    return summary
