"""Hunting, network analytics and analysis of single subjects."""

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app.api.deps import Context, require
from app.core.errors import BadRequestError
from app.services.semantic import TimeRange
from app.siem.clusters import ClusterResult, ClusterService
from app.siem.hunts import TEMPLATES, SavedSearch, SearchInput, Template
from app.siem.investigation import Analysis
from app.siem.ioc import describe
from app.siem.logs import LogQuery
from app.siem.rulebook import tactics, techniques

router = APIRouter(tags=["hunting"])
Reader = Annotated[Context, Depends(require("logs:read"))]


class Hunt(BaseModel):
    range: TimeRange
    query: str = Field(default="", max_length=2000)


class WindowHunt(Hunt):
    group: str = Field(max_length=60)
    minutes: int = Field(default=10, ge=1, le=1440)
    metric: Literal["count", "distinct"] = "count"
    of: str = Field(default="", max_length=60)
    threshold: int = Field(default=10, ge=1)


class StatisticsHunt(Hunt):
    group: str = Field(max_length=60)


class Subject(BaseModel):
    kind: Literal["user", "host", "address", "indicator"]
    value: str = Field(min_length=1, max_length=2000)
    days: int = Field(default=7, ge=1, le=90)


@router.post("/hunts/clusters")
def clusters(context: Reader, hunt: Hunt) -> ClusterResult:
    """Groups similar events, the most suspicious groups first, each with its reasons."""
    return ClusterService(context.services.db).find(hunt.query, hunt.range)


class FreeText(BaseModel):
    text: str = Field(min_length=1, max_length=200_000)


@router.post("/hunts/extract")
def extract_indicators(context: Reader, data: FreeText) -> dict[str, list[str]]:
    """Addresses, domains, hashes, mail addresses and vulnerabilities in a text, such as a report.
    Values that were written as hxxp://bad[.]example are read too."""
    return describe(data.text)


@router.get("/hunts/templates")
def templates(context: Reader) -> list[Template]:
    return TEMPLATES


@router.get("/hunts/saved")
def saved(context: Reader) -> list[SavedSearch]:
    return context.services.hunts.saved(context.user.email)


@router.post("/hunts/saved", status_code=201)
def save(context: Reader, data: SearchInput) -> SavedSearch:
    return context.services.hunts.save(data, context.user.email)


@router.put("/hunts/saved/{search_id}")
def update(context: Reader, search_id: UUID, data: SearchInput) -> SavedSearch:
    return context.services.hunts.save(data, context.user.email, search_id)


@router.delete("/hunts/saved/{search_id}", status_code=204)
def delete(context: Reader, search_id: UUID) -> None:
    context.services.hunts.delete(search_id, context.user.email, context.is_admin)


@router.get("/hunts/history")
def history(context: Reader) -> list[dict[str, Any]]:
    return context.services.hunts.history(context.user.email)


@router.post("/hunts/history", status_code=204)
def remember(context: Reader, query: LogQuery, matches: Annotated[int, Query(ge=0)] = 0) -> None:
    context.services.hunts.remember(query.query, context.user.email, matches)


@router.delete("/hunts/history", status_code=204)
def forget(context: Reader) -> None:
    context.services.hunts.forget(context.user.email)


@router.post("/hunts/windows")
def windows(context: Reader, hunt: WindowHunt) -> list[dict[str, Any]]:
    """The busiest rolling window for each value, for example the most failed logons in ten
    minutes for each address."""
    return context.services.hunts.windows(
        hunt.query, hunt.range, hunt.group, hunt.minutes, hunt.metric, hunt.of, hunt.threshold
    )


@router.post("/hunts/statistics")
def statistics(context: Reader, hunt: StatisticsHunt) -> dict[str, Any]:
    return context.services.hunts.statistics(hunt.query, hunt.range, hunt.group)


@router.post("/hunts/correlate")
def correlate(context: Reader, hunt: Hunt) -> dict[str, Any]:
    return context.services.hunts.correlate(hunt.query, hunt.range)


@router.post("/hunts/timeline")
def timeline(context: Reader, hunt: Hunt) -> list[dict[str, Any]]:
    return context.services.hunts.timeline(hunt.query, hunt.range)


@router.post("/hunts/analyze")
def analyze(
    context: Annotated[Context, Depends(require("assistant:use"))], subject: Subject
) -> Analysis:
    """What is known about an account, a computer, an address or an indicator."""
    if "logs:read" not in context.permissions:
        raise BadRequestError("Your role cannot read logs.")
    investigator = context.services.investigator
    if subject.kind == "indicator":
        analysis = investigator.indicator(subject.value)
    else:
        analysis = investigator.entity(subject.kind, subject.value, subject.days)
    context.audit("analysis.subject", resource=subject.value[:200], kind=subject.kind)
    return analysis


@router.get("/hunts/techniques/{technique_id}")
def technique(context: Reader, technique_id: str) -> dict[str, Any]:
    """What a technique means, and what this installation does about it."""
    known = techniques().get(technique_id.upper())
    if known is None:
        raise BadRequestError("This technique is not used by any rule.")
    rules = [r for r in context.services.rules.all() if known.id in r.mitre]
    return {
        "id": known.id, "name": known.name, "tactics": [tactics()[t] for t in known.tactics],
        "link": f"https://attack.mitre.org/techniques/{known.id.replace('.', '/')}/",
        "rules": [{"id": r.id, "name": r.name, "is_enabled": r.is_enabled,
                   "description": r.description, "investigation": r.investigation}
                  for r in rules],
    }  # fmt: skip


# --- network ---


@router.get("/network/overview")
def network(context: Reader, start: datetime, end: datetime) -> dict[str, Any]:
    return context.services.network.overview(TimeRange(start=start, end=end))


@router.get("/network/relations")
def relations(
    context: Reader, start: datetime, end: datetime,
    address: Annotated[str, Query(max_length=60)] = "",
) -> dict[str, Any]:  # fmt: skip
    return context.services.network.relations(TimeRange(start=start, end=end), address)
