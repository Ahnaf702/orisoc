"""Notebooks of a hunt, dashboards about security, and the comparison of two searches.

All of them are made of searches in the search language, so they follow what a person may see, and
nobody writes SQL. A result in a notebook is kept with the time and the search that made it: a hunt
can be read later, when the events are gone.
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.errors import BadRequestError
from app.core.postgres import Postgres
from app.services.semantic import TimeRange
from app.services.store import Record, Store
from app.siem.logs import LogQuery, LogSearchService
from app.siem.query import QueryError, SqlBuilder, column, is_source_field, parse_query
from app.siem.schema import FIELDS

MAX_JOIN = 100_000  # values of the key that are compared
MAX_MINUTES = 7 * 24 * 60


def _search(value: str) -> str:
    try:
        parse_query(value)
    except QueryError as exc:
        raise ValueError(str(exc)) from exc
    return value


def _field(value: str) -> str:
    if value and not ((value in FIELDS and FIELDS[value].groupable) or is_source_field(value)):
        raise ValueError(f"{value} cannot be counted")
    return value


class Panel(BaseModel):
    """One figure, a course over time, or the most frequent values."""

    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=120)
    query: str = Field(default="", max_length=2000)
    show: Literal["number", "time", "top"] = "number"
    field: str = Field(default="", max_length=80)
    hours: int = Field(default=24, ge=1, le=24 * 90)
    warn_at: int = Field(default=0, ge=0)  # from this number on it is worth a look. 0: never

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        return _search(value)

    @field_validator("field")
    @classmethod
    def _name(cls, value: str) -> str:
        return _field(value)


class Board(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(default="", max_length=1000)
    panels: list[Panel] = Field(min_length=1, max_length=24)


class JoinInput(BaseModel):
    """Which values of a field are in both searches, or only in the first one."""

    model_config = ConfigDict(extra="forbid")
    first: str = Field(min_length=1, max_length=2000)
    second: str = Field(min_length=1, max_length=2000)
    first_field: str = Field(max_length=80)
    second_field: str = Field(default="", max_length=80)  # empty: the same field
    keep: Literal["both", "first_only"] = "both"
    within_minutes: int = Field(
        default=0, ge=0, le=MAX_MINUTES
    )  # the second follows within. 0: any order
    limit: int = Field(default=100, ge=1, le=1000)

    @field_validator("first", "second")
    @classmethod
    def _query(cls, value: str) -> str:
        return _search(value)

    @field_validator("first_field", "second_field")
    @classmethod
    def _names(cls, value: str) -> str:
        return _field(value)


class Cell(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["text", "search", "top", "join"]
    text: str = Field(default="", max_length=20_000)  # the note, or the search
    field: str = Field(default="", max_length=80)
    join: JoinInput | None = None
    result: dict[str, Any] | None = None  # written by OriSOC

    @field_validator("field")
    @classmethod
    def _name(cls, value: str) -> str:
        return _field(value)


class Notebook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=3, max_length=2000)  # what the hunt wants to know
    start: datetime
    end: datetime
    techniques: list[Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]] = Field(
        default_factory=list, max_length=20
    )
    case_id: UUID | None = None
    conclusion: str = Field(default="", max_length=10_000)
    cells: list[Cell] = Field(default_factory=list, max_length=100)


class BoardService:
    def __init__(self, pg: Postgres, logs: LogSearchService) -> None:
        self.logs, self.db = logs, logs.db
        self.boards = Store(pg, "board", Board, "dashboard")
        self.notebooks = Store(pg, "notebook", Notebook, "notebook")

    # --- dashboards ---

    def panel(self, panel: Panel, now: datetime | None = None) -> dict[str, Any]:
        end = now or datetime.now(UTC)
        period = TimeRange(start=end - timedelta(hours=panel.hours), end=end)
        if panel.show == "top":
            found = self.logs.top_values(panel.query, period, panel.field or "user", 10)
            return {
                "values": found.values,
                "total": found.total,
                "warn": self._warns(panel, found.total),
            }
        page = self.logs.search(LogQuery(range=period, query=panel.query, page_size=1))
        before = self.logs.extent(LogQuery(
            range=TimeRange(start=period.start - timedelta(hours=panel.hours), end=period.start),
            query=panel.query))[0]  # fmt: skip
        return {"total": page.total, "before": before, "warn": self._warns(panel, page.total),
                "buckets": page.histogram.buckets, "counts": page.histogram.counts}  # fmt: skip

    @staticmethod
    def _warns(panel: Panel, total: int) -> bool:
        return bool(panel.warn_at and total >= panel.warn_at)

    # --- two searches ---

    def join(self, data: JoinInput, period: TimeRange) -> dict[str, Any]:
        """Both sides are limited, and a limit that was reached is named: then something can be
        missing in the answer."""
        sql = SqlBuilder(period=(period.start, period.end))
        kind = "DateTime64(3, 'UTC')"
        when = f"e.timestamp >= {sql.bind(period.start, kind)} AND e.timestamp < {sql.bind(period.end, kind)}"
        first, second = (
            f"toString({column(data.first_field)})",
            f"toString({column(data.second_field or data.first_field)})",
        )
        table = self.logs.table

        def side(query: str, key: str) -> str:
            return (f"SELECT {key} AS k, count() AS n, min(e.timestamp) AS a, max(e.timestamp) AS b, "
                    f"arraySort(groupArray(1000)(e.timestamp)) AS times FROM {table} WHERE {when} AND "
                    f"{sql.where(parse_query(query))} AND {key} NOT IN ('', '0') GROUP BY k "
                    f"ORDER BY k LIMIT {MAX_JOIN + 1}")  # fmt: skip

        left, right = side(data.first, first), side(data.second, second)
        if data.keep == "first_only":
            body = (f"SELECT l.k, l.n, l.a, l.b, toUInt64(0), l.a, l.b FROM ({left}) AS l LEFT ANTI JOIN "
                    f"({right}) AS r ON l.k = r.k")  # fmt: skip
        else:
            follows = ""
            if data.within_minutes:
                seconds = int(data.within_minutes) * 60
                follows = (f" WHERE arrayExists(x -> arrayExists(y -> y >= x AND y <= x + INTERVAL {seconds} "
                           "SECOND, r.times), l.times)")  # fmt: skip
            body = (f"SELECT l.k, l.n, l.a, l.b, r.n, r.a, r.b FROM ({left}) AS l INNER JOIN ({right}) AS r "
                    f"ON l.k = r.k{follows}")  # fmt: skip
        rows = self.db.query(
            f"{body} ORDER BY l.n DESC, l.k LIMIT {data.limit + 1}", sql.params
        ).rows
        counts = self.db.query(
            f"SELECT (SELECT uniqExact({first}) FROM {table} WHERE {when} AND {sql.where(parse_query(data.first))}), "
            f"(SELECT uniqExact({second}) FROM {table} WHERE {when} AND {sql.where(parse_query(data.second))})",
            sql.params).rows[0]  # fmt: skip
        return {
            "rows": [{"value": r[0], "first": {"events": int(r[1]), "from": r[2], "to": r[3]},
                      "second": {"events": int(r[4]), "from": r[5], "to": r[6]} if data.keep == "both" else None}
                     for r in rows[: data.limit]],
            "is_cut": len(rows) > data.limit or max(counts) > MAX_JOIN,
            "values_first": int(counts[0]), "values_second": int(counts[1]),
        }  # fmt: skip

    # --- notebooks ---

    def run(self, notebook_id: UUID, index: int, actor: str) -> Record[Notebook]:
        """Runs one cell, and keeps what came back with its time and a sum."""
        record = self.notebooks.get(notebook_id)
        data = record.data.model_copy(deep=True)
        if not 0 <= index < len(data.cells):
            raise BadRequestError("There is no such cell.")
        cell = data.cells[index]
        period = TimeRange(start=data.start, end=data.end)
        if cell.kind == "text":
            raise BadRequestError("This cell is a note.")
        if cell.kind == "join":
            if cell.join is None:
                raise BadRequestError("This cell has no second search.")
            found = self.join(cell.join, period)
        elif cell.kind == "top":
            values = self.logs.top_values(cell.text, period, cell.field or "user", 50)
            found = {"values": values.values, "total": values.total}
        else:
            page = self.logs.search(LogQuery(range=period, query=cell.text, page_size=50))
            found = {"rows": page.rows, "total": page.total}
        plain = json.loads(json.dumps(found, default=str))
        cell.result = {**plain, "ran_at": datetime.now(UTC).isoformat(), "ran_by": actor,
                       "sha256": hashlib.sha256(json.dumps(plain, sort_keys=True).encode()).hexdigest()}  # fmt: skip
        return self.notebooks.update(
            notebook_id, record.name, data, actor, record.version, change="ran"
        )

    def save_notebook(
        self, name: str, data: Notebook, actor: str, notebook_id: UUID | None = None, version: int = 0
    ) -> Record[Notebook]:  # fmt: skip
        """Results come from OriSOC only: one that a person sends counts when it is the stored one."""
        known = {}
        if notebook_id:
            known = {
                c.result["sha256"]: c.result
                for c in self.notebooks.get(notebook_id).data.cells
                if c.result
            }
        clean = data.model_copy(deep=True)
        for cell in clean.cells:
            cell.result = known.get(str((cell.result or {}).get("sha256", "")))
        if notebook_id:
            return self.notebooks.update(notebook_id, name, clean, actor, version)
        return self.notebooks.create(name, clean, actor)
