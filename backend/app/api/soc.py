from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends

from app.api.dashboards import RangeDep, require_export
from app.api.deps import Context, require
from app.api.metrics import failing_rules
from app.services.csv_export import csv_response
from app.siem.posture import Posture, posture
from app.siem.soc import ServiceState, SocOverview, SocReport

router = APIRouter(prefix="/soc", tags=["SOC"])
Reader = Annotated[Context, Depends(require("soc:read"))]


@router.get("/overview")
def overview(context: Reader, time_range: RangeDep) -> SocOverview:
    result = context.services.soc.overview(time_range)
    if "logs:read" not in context.permissions:
        # Viewers see totals, not the names and addresses of people and computers.
        result.failed_logon_sources = result.failed_logon_users = []
        result.blocked_sources = result.threat_hosts = []
        result.attackers = result.targets = result.domains = []
    result.open_cases = context.services.cases.open_by_severity()
    result.posture = _posture(context, result)
    return result


def _posture(context: Context, overview: SocOverview) -> Posture:
    services = context.services
    assets = services.assets.posture()
    risky = [e for e in services.behavior.entities(days=2) if e["score"] >= 60]
    return posture({
        "critical_alerts": overview.open_alerts.get("critical", 0),
        "high_alerts": overview.open_alerts.get("high", 0),
        "exploited": assets["exploited"], "critical_assets": assets["critical_assets"],
        "risky_entities": len(risky),
        "silent_sources": sum(s.state == "silent" for s in services.sources.all()),
        "failing_rules": failing_rules(services),
    })  # fmt: skip


@router.get("/report", response_model=SocReport)
def report(context: Reader, time_range: RangeDep, format: Literal["json", "csv"] = "json") -> Any:
    data = context.services.soc.report(time_range)
    if "logs:read" not in context.permissions:
        data.hosts = data.users = []
    if format == "json":
        return data
    require_export(context)
    context.audit("export.report", start=time_range.start, end=time_range.end)
    rows: list[list[Any]] = [
        ["period", "start", data.range.start],
        ["period", "end", data.range.end],
    ]
    rows += [["figure", name, f.value] for name, f in data.figures.items()]
    for section, counts in (
        ("alerts by severity", data.alerts_by_severity),
        ("alerts by status", data.alerts_by_status),
    ):  # fmt: skip
        rows += [[section, name, count] for name, count in counts.items()]
    for section, items in (
        ("alerts by rule", data.alerts_by_rule), ("alerts by day", data.alerts_by_day),
        ("technique", data.techniques), ("host", data.hosts), ("user", data.users),
        ("log source", data.sources), ("event category", data.events_by_category),
    ):  # fmt: skip
        rows += [[section, item.name, item.count] for item in items]
    rows += [
        ["response", "minutes to acknowledge", data.minutes_to_acknowledge],
        ["response", "minutes to close", data.minutes_to_close],
        ["response", "false positives, percent", data.false_positive_percent],
    ]
    day: datetime = data.range.start
    return csv_response(f"soc-report-{day:%Y-%m-%d}.csv", ["section", "name", "value"], rows)


@router.get("/services")
def services(context: Annotated[Context, Depends(require("sources:read"))]) -> list[ServiceState]:
    return context.services.soc.services()
