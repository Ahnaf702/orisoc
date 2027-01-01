"""Search in security events: pages, a histogram, the most common values, and export."""

from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, NotFoundError
from app.services.semantic import TimeRange, buckets, choose_interval
from app.siem.query import QueryError, SqlBuilder, column, is_source_field, parse_query
from app.siem.schema import COLUMNS, FIELDS

LIST_COLUMNS = ["event_id", "timestamp", "source_type", "source_name", "category", "action",
                "outcome", "severity", "host", "user", "src_ip", "dst_ip", "dst_port", "message",
                "threat_indicator", "parse_status"]  # fmt: skip
SortColumn = Literal["timestamp", "received_at", "severity", "host", "user", "src_ip", "bytes_out"]
MAX_OFFSET = 10_000
_STEPS = {"minute": "toStartOfMinute", "five_minutes": "toStartOfFiveMinutes",
          "hour": "toStartOfHour", "day": "toStartOfDay", "week": "toMonday"}  # fmt: skip


class LogQuery(BaseModel):
    range: TimeRange
    query: str = Field(default="", max_length=2000)
    sort: SortColumn = "timestamp"
    descending: bool = True
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=200)


class Histogram(BaseModel):
    interval: str
    buckets: list[datetime]
    counts: list[int]


class LogPage(BaseModel):
    rows: list[dict[str, Any]]
    total: int
    page: int
    page_size: int
    last_page: int
    histogram: Histogram
    elapsed_ms: float
    rows_read: int


class FieldValues(BaseModel):
    field: str
    values: list[tuple[str, int]]
    total: int


class LogSearchService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.analytics}.security_events AS e"

    @staticmethod
    def where(query: str, time_range: TimeRange) -> tuple[str, dict[str, Any]]:
        sql = SqlBuilder(period=(time_range.start, time_range.end))
        kind = "DateTime64(3, 'UTC')"
        try:
            terms = sql.where(parse_query(query))
        except QueryError as exc:
            raise BadRequestError(str(exc)) from exc
        return (
            f"e.timestamp >= {sql.bind(time_range.start, kind)} "
            f"AND e.timestamp < {sql.bind(time_range.end, kind)} AND {terms}",
            sql.params,
        )

    def search(self, q: LogQuery) -> LogPage:
        offset = (q.page - 1) * q.page_size
        if offset > MAX_OFFSET:
            raise BadRequestError(
                f"Paging stops after {MAX_OFFSET:,} events. Narrow the time range or the search."
            )
        where, params = self.where(q.query, q.range)
        direction = "DESC" if q.descending else "ASC"
        rows = self.db.query(
            f"SELECT {', '.join(f'e.{c} AS {c}' for c in LIST_COLUMNS)} FROM {self.table} "
            f"WHERE {where} ORDER BY e.{q.sort} {direction}, e.event_id "
            "LIMIT {limit:UInt32} OFFSET {offset:UInt32}",
            {**params, "limit": q.page_size, "offset": offset},
        )
        interval = choose_interval(q.range, None)
        counted = self.db.query(
            f"SELECT toDateTime({_STEPS[interval]}(toDateTime(e.timestamp, 'UTC')), 'UTC') AS b, "
            f"count() FROM {self.table} WHERE {where} GROUP BY b",
            params,
        )
        found = {bucket: int(count) for bucket, count in counted.rows}
        axis = buckets(q.range, interval)
        total = sum(found.values())
        reachable = min(total, MAX_OFFSET + q.page_size)
        return LogPage(
            rows=rows.dicts(), total=total, page=q.page, page_size=q.page_size,
            last_page=max(1, -(-reachable // q.page_size)),
            histogram=Histogram(interval=interval, buckets=axis,
                                counts=[found.get(b, 0) for b in axis]),
            elapsed_ms=round(rows.elapsed_ms + counted.elapsed_ms, 2),
            rows_read=rows.rows_read + counted.rows_read,
        )  # fmt: skip

    def top_values(
        self, query: str, time_range: TimeRange, field: str, limit: int = 10
    ) -> FieldValues:
        if not (field in FIELDS and FIELDS[field].groupable) and not is_source_field(field):
            raise BadRequestError(f"{field} is not a field that can be counted.")
        where, params = self.where(query, time_range)
        rows = self.db.query(
            f"SELECT toString({column(field)}) AS v, count() AS n FROM {self.table} WHERE {where} "
            "AND v NOT IN ('', '0') GROUP BY v ORDER BY n DESC, v LIMIT {limit:UInt32}",
            {**params, "limit": limit},
        ).rows
        total = self.db.query(f"SELECT count() FROM {self.table} WHERE {where}", params).rows[0][0]
        return FieldValues(field=field, values=[(v, int(n)) for v, n in rows], total=int(total))

    def get(self, event_id: UUID, timestamp: datetime | None) -> dict[str, Any]:
        """With the timestamp, ClickHouse reads one partition only."""
        clause, params = "event_id = {id:UUID}", dict[str, Any](id=str(event_id))
        if timestamp:
            clause += " AND timestamp BETWEEN {a:DateTime64(3, 'UTC')} AND {b:DateTime64(3, 'UTC')}"
            params["a"] = timestamp - timedelta(milliseconds=1)
            params["b"] = timestamp + timedelta(milliseconds=1)
        rows = self.db.query(
            f"SELECT {', '.join(COLUMNS)} FROM {self.db.analytics}.security_events "
            f"WHERE {clause} LIMIT 1",
            params,
        ).dicts()
        if not rows:
            raise NotFoundError("This event does not exist, or its retention period has passed.")
        return rows[0]

    def extent(self, q: LogQuery) -> tuple[int, set[str]]:
        """How many events an export has, and from which sources."""
        where, params = self.where(q.query, q.range)
        count, sources = self.db.query(
            f"SELECT count(), groupUniqArray(1000)(e.source_name) FROM {self.table} WHERE {where}",
            params,
        ).rows[0]
        return int(count), set(sources)

    def export(self, q: LogQuery, max_rows: int) -> tuple[list[str], Iterator[list[Any]]]:
        where, params = self.where(q.query, q.range)
        columns = [c for c in COLUMNS if c not in ("retention_days",)]
        result = self.db.query(
            f"SELECT {', '.join(f'e.{c} AS {c}' for c in columns)} FROM {self.table} WHERE {where} "
            f"ORDER BY e.{q.sort} {'DESC' if q.descending else 'ASC'}, e.event_id "
            "LIMIT {limit:UInt32}",
            {**params, "limit": max_rows},
        )
        return columns, (list(row) for row in result.rows)
