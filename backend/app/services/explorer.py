"""Event explorer: filter, sort and page through individual events."""

from collections.abc import Iterator
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, NotFoundError
from app.services.semantic import Filters, TimeRange, plan_source

LIST_COLUMNS = [
    "event_id", "timestamp", "category", "event_name", "source", "status", "status_code",
    "duration_ms", "revenue", "user_id", "account_id", "country", "platform", "plan", "product",
    "endpoint", "environment", "message",
]  # fmt: skip
SortColumn = Literal["timestamp", "event_name", "source", "status", "status_code", "duration_ms",
                     "revenue", "user_id", "country"]  # fmt: skip
MAX_OFFSET = 10_000


class EventQuery(BaseModel):
    range: TimeRange
    filters: Filters = Filters()
    search: str = Field(default="", max_length=200)
    user_id: str = Field(default="", max_length=200)
    account_id: str = Field(default="", max_length=200)
    min_duration_ms: float | None = Field(default=None, ge=0)
    sort: SortColumn = "timestamp"
    descending: bool = True
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=200)


class EventPage(BaseModel):
    columns: list[str]
    rows: list[dict[str, Any]]
    total: int
    page: int
    page_size: int
    last_page: int
    elapsed_ms: float
    rows_read: int


class ExplorerService:
    def __init__(self, db: Database) -> None:
        self.db = db

    def _where(self, query: EventQuery) -> tuple[str, str, dict[str, Any]]:
        source = plan_source(self.db.analytics, query.range, query.filters, force_raw=True)
        clauses, params = [source.where], dict(source.params)
        if query.user_id:
            clauses.append("t.user_id = {user_id:String}")
            params["user_id"] = query.user_id
        if query.account_id:
            clauses.append("t.account_id = {account_id:String}")
            params["account_id"] = query.account_id
        if query.min_duration_ms is not None:
            clauses.append("t.duration_ms >= {min_duration:Float64}")
            params["min_duration"] = query.min_duration_ms
        if query.search:
            # positionCaseInsensitive has no wildcards, so nothing in the text is special.
            clauses.append(
                "(positionCaseInsensitiveUTF8(t.message, {search:String}) > 0"
                " OR positionCaseInsensitiveUTF8(t.endpoint, {search:String}) > 0"
                " OR arrayExists(v -> positionCaseInsensitiveUTF8(v, {search:String}) > 0,"
                " mapValues(t.properties)))"
            )
            params["search"] = query.search
        return source.table, " AND ".join(clauses), params

    def page(self, query: EventQuery) -> EventPage:
        offset = (query.page - 1) * query.page_size
        if offset > MAX_OFFSET:
            raise BadRequestError(
                f"Paging stops after {MAX_OFFSET:,} events. Narrow the time range or add filters."
            )
        table, where, params = self._where(query)
        direction = "DESC" if query.descending else "ASC"
        rows = self.db.query(
            f"SELECT {', '.join(f't.{c} AS {c}' for c in LIST_COLUMNS)} FROM {table} "
            f"WHERE {where} ORDER BY t.{query.sort} {direction} NULLS LAST, t.event_id "
            "LIMIT {limit:UInt32} OFFSET {offset:UInt32}",
            {**params, "limit": query.page_size, "offset": offset},
        )
        count = self.db.query(f"SELECT count() FROM {table} WHERE {where}", params)
        total = int(count.rows[0][0])
        reachable = min(total, MAX_OFFSET + query.page_size)
        return EventPage(
            columns=LIST_COLUMNS, rows=rows.dicts(), total=total, page=query.page,
            page_size=query.page_size,
            last_page=max(1, -(-reachable // query.page_size)),
            elapsed_ms=round(rows.elapsed_ms + count.elapsed_ms, 2),
            rows_read=rows.rows_read + count.rows_read,
        )  # fmt: skip

    def get(self, event_id: UUID, timestamp: datetime | None = None) -> dict[str, Any]:
        """The timestamp is optional. With it, ClickHouse reads one partition only."""
        clause, params = "event_id = {id:UUID}", {"id": str(event_id)}
        if timestamp is not None:
            clause += " AND timestamp = {ts:DateTime64(3, 'UTC')}"
            params["ts"] = timestamp  # type: ignore[assignment]
        result = self.db.query(
            f"SELECT * FROM {self.db.analytics}.events WHERE {clause} LIMIT 1", params
        )
        if not result.rows:
            raise NotFoundError("This event does not exist, or its retention period has passed.")
        return result.dicts()[0]

    def export(self, query: EventQuery, max_rows: int) -> tuple[list[str], Iterator[list[Any]]]:
        table, where, params = self._where(query)
        columns = [*LIST_COLUMNS, "properties"]
        direction = "DESC" if query.descending else "ASC"
        result = self.db.query(
            f"SELECT {', '.join(f't.{c} AS {c}' for c in columns)} FROM {table} WHERE {where} "
            f"ORDER BY t.{query.sort} {direction} NULLS LAST, t.event_id LIMIT {{limit:UInt32}}",
            {**params, "limit": max_rows},
        )
        return columns, (list(row) for row in result.rows)
