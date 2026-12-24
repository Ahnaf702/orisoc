"""Metric and dimension definitions, shared by every dashboard query.

SQL text comes only from this file. Request values reach ClickHouse as bound parameters,
and names are looked up in these dictionaries, so no user input is ever put into SQL text.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.core.errors import BadRequestError

Unit = Literal["count", "usd", "percent", "ms"]
Metric = Literal["events", "active_users", "revenue", "orders", "signups", "error_rate",
                 "latency_p50", "latency_p95"]  # fmt: skip
Dimension = Literal["event_name", "category", "source", "country", "platform", "plan", "product",
                    "endpoint", "environment", "status"]  # fmt: skip

MAX_RANGE = timedelta(days=731)


@dataclass(frozen=True)
class MetricDef:
    label: str
    unit: Unit
    raw: str  # expression over events
    rollup: str  # expression over events_hourly
    additive: bool  # empty buckets are zero, not unknown
    good_when_up: bool | None


_RAW_P = "quantilesTDigestIf(0.5, 0.95, 0.99)(ifNull(duration_ms, 0), event_name = 'api_request' AND isNotNull(duration_ms))"  # noqa: E501
_ROLLUP_P = "quantilesTDigestIfMerge(0.5, 0.95, 0.99)(latency_state)"

METRICS: dict[str, MetricDef] = {
    "events": MetricDef("Events", "count", "count()", "sum(t.events)", True, None),
    "active_users": MetricDef(
        "Active users", "count", "uniqIf(user_id, toUInt8(user_id != ''))",
        "uniqIfMerge(users_state)", True, True,
    ),
    "revenue": MetricDef(
        "Net revenue", "usd", "toFloat64(sum(t.revenue))", "toFloat64(sum(t.revenue))", True, True
    ),
    "orders": MetricDef(
        "Orders", "count", "countIf(event_name = 'order_completed')", "sum(t.orders)", True, True
    ),
    "signups": MetricDef(
        "Sign-ups", "count", "countIf(event_name = 'signup_completed')", "sum(t.signups)", True,
        True,
    ),
    "error_rate": MetricDef(
        "API error rate", "percent",
        "100 * countIf(event_name = 'api_request' AND t.status = 'error')"
        " / nullIf(countIf(event_name = 'api_request'), 0)",
        "100 * sum(t.failed_requests) / nullIf(sum(t.requests), 0)", False, False,
    ),
    "latency_p50": MetricDef(
        "API latency, median", "ms", f"{_RAW_P}[1]", f"{_ROLLUP_P}[1]", False, False
    ),
    "latency_p95": MetricDef(
        "API latency, p95", "ms", f"{_RAW_P}[2]", f"{_ROLLUP_P}[2]", False, False
    ),
}  # fmt: skip

DIMENSIONS: dict[str, str] = {
    "event_name": "Event", "category": "Category", "source": "Service", "country": "Country",
    "platform": "Platform", "plan": "Plan", "product": "Product", "endpoint": "Endpoint",
    "environment": "Environment", "status": "Status",
}  # fmt: skip
ROLLUP_DIMENSIONS = frozenset({"event_name", "category", "source", "country", "platform"})

FilterValue = Annotated[str, StringConstraints(max_length=200)]
FilterValues = Annotated[list[FilterValue], Field(max_length=50)]


class Filters(BaseModel):
    """Values within one field are alternatives. Different fields all have to match."""

    model_config = ConfigDict(extra="forbid")

    event_name: FilterValues = []
    category: FilterValues = []
    source: FilterValues = []
    country: FilterValues = []
    platform: FilterValues = []
    plan: FilterValues = []
    product: FilterValues = []
    endpoint: FilterValues = []
    environment: FilterValues = []
    status: FilterValues = []

    def active(self) -> dict[str, list[str]]:
        return {name: values for name in DIMENSIONS if (values := getattr(self, name))}


class TimeRange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _check(self) -> Self:
        for name in ("start", "end"):
            value: datetime = getattr(self, name)
            value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
            setattr(self, name, value)
        if self.end <= self.start:
            raise ValueError("end must be after start")
        if self.end - self.start > MAX_RANGE:
            raise ValueError("the range is longer than two years")
        return self

    @property
    def span(self) -> timedelta:
        return self.end - self.start

    def aligned(self) -> "TimeRange":
        """Widen ranges of a day or more to whole hours, so the hourly rollup can answer them."""
        if self.span < timedelta(hours=24):
            return self
        start = self.start.replace(minute=0, second=0, microsecond=0)
        end = self.end.replace(minute=0, second=0, microsecond=0)
        if end < self.end:
            end += timedelta(hours=1)
        return TimeRange(start=start, end=end)

    @property
    def is_hour_aligned(self) -> bool:
        return all((t.minute, t.second, t.microsecond) == (0, 0, 0) for t in (self.start, self.end))


Interval = Literal["minute", "five_minutes", "hour", "day", "week"]
_INTERVALS: dict[str, tuple[timedelta, str]] = {
    "minute": (timedelta(minutes=1), "toStartOfMinute({t})"),
    "five_minutes": (timedelta(minutes=5), "toStartOfFiveMinutes({t})"),
    "hour": (timedelta(hours=1), "toStartOfHour({t})"),
    "day": (timedelta(days=1), "toStartOfDay({t}, 'UTC')"),
    "week": (timedelta(weeks=1), "toDateTime(toStartOfWeek({t}, 1, 'UTC'), 'UTC')"),
}
MAX_BUCKETS = 1500


def choose_interval(time_range: TimeRange, wanted: Interval | None) -> Interval:
    if wanted is not None:
        if time_range.span / _INTERVALS[wanted][0] > MAX_BUCKETS:
            raise BadRequestError("This interval is too fine for the time range.")
        return wanted
    if time_range.span <= timedelta(hours=2):
        return "minute"
    if time_range.span <= timedelta(hours=12):
        return "five_minutes"
    if time_range.span <= timedelta(days=4):
        return "hour"
    if time_range.span <= timedelta(days=120):
        return "day"
    return "week"


def bucket_start(moment: datetime, interval: Interval) -> datetime:
    moment = moment.replace(second=0, microsecond=0)
    if interval == "minute":
        return moment
    if interval == "five_minutes":
        return moment.replace(minute=moment.minute - moment.minute % 5)
    moment = moment.replace(minute=0)
    if interval == "hour":
        return moment
    moment = moment.replace(hour=0)
    if interval == "day":
        return moment
    return moment - timedelta(days=moment.weekday())


def buckets(time_range: TimeRange, interval: Interval) -> list[datetime]:
    step = _INTERVALS[interval][0]
    current = bucket_start(time_range.start, interval)
    found: list[datetime] = []
    while current < time_range.end:
        found.append(current)
        current += step
    return found


@dataclass(frozen=True)
class Source:
    """The table a query reads, with its WHERE clause and bound parameters."""

    table: str
    is_rollup: bool
    where: str
    params: dict[str, Any]

    def metric(self, name: str) -> str:
        definition = METRICS[name]
        return definition.rollup if self.is_rollup else definition.raw

    def bucket(self, interval: Interval) -> str:
        column = "t.hour" if self.is_rollup else "toDateTime(t.timestamp, 'UTC')"
        return _INTERVALS[interval][1].format(t=column)


def plan_source(
    database: str,
    time_range: TimeRange,
    filters: Filters,
    dimensions: tuple[str, ...] = (),
    *,
    interval: Interval | None = None,
    force_raw: bool = False,
) -> Source:
    """Use the hourly rollup when it can give the same answer as the raw table."""
    active = filters.active()
    needed = set(active) | set(dimensions)
    rollup = (
        not force_raw
        and time_range.is_hour_aligned
        and needed <= ROLLUP_DIMENSIONS
        and interval not in ("minute", "five_minutes")
    )
    column = "t.hour" if rollup else "t.timestamp"
    kind = "DateTime('UTC')" if rollup else "DateTime64(3, 'UTC')"
    clauses = [f"{column} >= {{start:{kind}}}", f"{column} < {{end:{kind}}}"]
    params: dict[str, Any] = {"start": time_range.start, "end": time_range.end}
    for name, values in active.items():
        clauses.append(f"t.{name} IN {{f_{name}:Array(String)}}")
        params[f"f_{name}"] = values
    table = "events_hourly" if rollup else "events"
    return Source(f"{database}.{table} AS t", rollup, " AND ".join(clauses), params)
