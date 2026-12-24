"""Queries behind the dashboard: KPI cards, trends and breakdowns."""

import math
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.services.semantic import (
    DIMENSIONS,
    METRICS,
    Dimension,
    Filters,
    Interval,
    Metric,
    Source,
    TimeRange,
    Unit,
    bucket_start,
    buckets,
    choose_interval,
    plan_source,
)

KPI_METRICS: tuple[Metric, ...] = (
    "revenue", "orders", "active_users", "events", "error_rate", "latency_p95",
)  # fmt: skip
OTHER = "Other"
NOT_SET = "(not set)"


class Kpi(BaseModel):
    metric: Metric
    label: str
    unit: Unit
    value: float | None
    previous: float | None
    change_percent: float | None
    good_when_up: bool | None
    trend: list[float | None]


class QueryInfo(BaseModel):
    source: str
    elapsed_ms: float
    rows_read: int


class Overview(BaseModel):
    range: TimeRange
    previous_range: TimeRange
    kpis: list[Kpi]
    query: QueryInfo


class Series(BaseModel):
    name: str
    values: list[float | None]


class TimeSeries(BaseModel):
    metric: Metric
    label: str
    unit: Unit
    interval: Interval
    range: TimeRange
    buckets: list[datetime]
    last_bucket_partial: bool
    series: list[Series]
    query: QueryInfo


class BreakdownRow(BaseModel):
    value: str
    metric_value: float | None
    events: int


class Breakdown(BaseModel):
    metric: Metric
    dimension: Dimension
    label: str
    dimension_label: str
    unit: Unit
    range: TimeRange
    rows: list[BreakdownRow]
    query: QueryInfo


def number(value: Any) -> float | None:
    if value is None:
        return None
    result = float(value)
    return result if math.isfinite(result) else None


def percent_change(current: float | None, previous: float | None) -> float | None:
    if current is None or not previous:
        return None
    return round(100 * (current - previous) / abs(previous), 1)


class DashboardService:
    def __init__(self, db: Database) -> None:
        self.db = db

    def _info(self, table: str, *results: Any) -> QueryInfo:
        return QueryInfo(
            source=table.split(".")[-1].split(" ")[0],
            elapsed_ms=round(sum(r.elapsed_ms for r in results), 2),
            rows_read=sum(r.rows_read for r in results),
        )

    def overview(
        self, time_range: TimeRange, filters: Filters, *, force_raw: bool = False
    ) -> Overview:
        current = time_range.aligned()
        previous = TimeRange(start=current.start - current.span, end=current.start)
        both = TimeRange(start=previous.start, end=current.end)
        source = plan_source(self.db.analytics, both, filters, force_raw=force_raw)
        column = "t.hour" if source.is_rollup else "t.timestamp"
        fields = ", ".join(f"{source.metric(m)} AS k_{m}" for m in KPI_METRICS)
        totals = self.db.query(
            f"SELECT {column} >= {{split:DateTime('UTC')}} AS is_current, {fields} "
            f"FROM {source.table} WHERE {source.where} GROUP BY is_current",
            {**source.params, "split": current.start},
        )
        by_period = {bool(row["is_current"]): row for row in totals.dicts()}

        interval = choose_interval(current, None)
        trend_source = plan_source(
            self.db.analytics, current, filters, interval=interval, force_raw=force_raw
        )
        trend = self.db.query(
            f"SELECT {trend_source.bucket(interval)} AS bucket, {fields_for(trend_source)} "
            f"FROM {trend_source.table} WHERE {trend_source.where} GROUP BY bucket",
            trend_source.params,
        )
        points = {_as_utc(row["bucket"]): row for row in trend.dicts()}
        axis = buckets(current, interval)

        kpis = []
        for metric in KPI_METRICS:
            definition = METRICS[metric]
            empty = 0.0 if definition.additive else None

            def pick(row: dict[str, Any] | None, m: str = metric, e: Any = empty) -> float | None:
                return e if row is None else number(row[f"k_{m}"])

            value, before = pick(by_period.get(True)), pick(by_period.get(False))
            kpis.append(
                Kpi(
                    metric=metric, label=definition.label, unit=definition.unit, value=value,
                    previous=before, change_percent=percent_change(value, before),
                    good_when_up=definition.good_when_up,
                    trend=[pick(points.get(b)) for b in axis],
                )
            )  # fmt: skip
        return Overview(
            range=current, previous_range=previous, kpis=kpis,
            query=self._info(source.table, totals, trend),
        )  # fmt: skip

    def timeseries(
        self,
        metric: Metric,
        time_range: TimeRange,
        filters: Filters,
        *,
        group_by: Dimension | None = None,
        interval: Interval | None = None,
        top: int = 5,
        force_raw: bool = False,
    ) -> TimeSeries:
        current = time_range.aligned()
        step = choose_interval(current, interval)
        source = plan_source(
            self.db.analytics, current, filters, (group_by,) if group_by else (),
            interval=step, force_raw=force_raw,
        )  # fmt: skip
        params = dict(source.params)
        extra: list[Any] = []
        names: list[str] = []
        group = "''"
        if group_by:
            largest = self.db.query(
                f"SELECT t.{group_by} AS name FROM {source.table} WHERE {source.where} "
                f"AND t.{group_by} != '' GROUP BY name HAVING {has_value(metric, source)} "
                f"ORDER BY {source.metric('events')} DESC, name LIMIT {{top:UInt8}}",
                {**params, "top": top},
            )
            extra.append(largest)
            names = [str(row[0]) for row in largest.rows]
            params["top_names"] = names
            # Everything else is computed as one group, so percentiles stay correct.
            group = (
                f"if(t.{group_by} IN {{top_names:Array(String)}}, t.{group_by}, {{other:String}})"
            )
            params["other"] = OTHER
        result = self.db.query(
            f"SELECT {source.bucket(step)} AS bucket, toString({group}) AS name, "
            f"{source.metric(metric)} AS value FROM {source.table} WHERE {source.where} "
            "GROUP BY bucket, name ORDER BY bucket",
            params,
        )
        axis = buckets(current, step)
        definition = METRICS[metric]
        found: dict[str, dict[datetime, float | None]] = {name: {} for name in names}
        for bucket, name, value in result.rows:
            found.setdefault(name, {})[_as_utc(bucket)] = number(value)
        if not found:
            found = {"": {}}
        empty = 0.0 if definition.additive else None
        series = [
            Series(name=name or definition.label, values=[points.get(b, empty) for b in axis])
            for name, points in found.items()
        ]
        # An "Other" line with nothing in it is noise.
        series = [s for s in series if s.name != OTHER or not group_by or any(v for v in s.values)]
        now = datetime.now(current.end.tzinfo)
        covered = min(current.end, now)
        return TimeSeries(
            metric=metric, label=definition.label, unit=definition.unit, interval=step,
            range=current, buckets=axis,
            last_bucket_partial=bool(axis) and bucket_start(covered, step) == axis[-1]
            and covered != axis[-1],
            series=series, query=self._info(source.table, *extra, result),
        )  # fmt: skip

    def breakdown(
        self,
        metric: Metric,
        dimension: Dimension,
        time_range: TimeRange,
        filters: Filters,
        *,
        limit: int = 10,
        force_raw: bool = False,
    ) -> Breakdown:
        current = time_range.aligned()
        source = plan_source(self.db.analytics, current, filters, (dimension,), force_raw=force_raw)
        value = source.metric(metric)
        result = self.db.query(
            f"SELECT toString(t.{dimension}) AS name, {value} AS value, "
            f"{source.metric('events')} AS n FROM {source.table} WHERE {source.where} "
            f"GROUP BY name HAVING {has_value(metric, source)} "
            "ORDER BY value DESC, name LIMIT {limit:UInt32}",
            {**source.params, "limit": limit},
        )
        definition = METRICS[metric]
        return Breakdown(
            metric=metric, dimension=dimension, label=definition.label,
            dimension_label=DIMENSIONS[dimension], unit=definition.unit, range=current,
            rows=[
                BreakdownRow(value=name or NOT_SET, metric_value=number(v), events=int(n))
                for name, v, n in result.rows
            ],
            query=self._info(source.table, result),
        )  # fmt: skip

    def dimension_values(self, limit: int = 100) -> dict[str, list[str]]:
        """Values for the filter menus, from the last 90 days."""
        result = self.db.query(
            " UNION ALL ".join(
                f"(SELECT '{name}' AS dimension, toString({name}) AS value, count() AS n "
                f"FROM {self.db.analytics}.events WHERE timestamp >= now() - INTERVAL 90 DAY "
                f"AND {name} != '' GROUP BY value ORDER BY n DESC LIMIT {int(limit)})"
                for name in DIMENSIONS
            )
        )
        values: dict[str, list[str]] = {name: [] for name in DIMENSIONS}
        for name, value, _count in result.rows:
            values[name].append(value)
        return {name: sorted(items) for name, items in values.items()}


def has_value(metric: str, source: Source) -> str:
    """Skip groups the metric says nothing about, such as the revenue of page views."""
    value = source.metric(metric)
    if METRICS[metric].additive:
        return f"{value} != 0"
    return f"isNotNull({value}) AND isFinite({value})"


def fields_for(source: Source) -> str:
    return ", ".join(f"{source.metric(m)} AS k_{m}" for m in KPI_METRICS)


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
