"""Work that takes longer than an answer: it says how far it is, and can be stopped.

One kind exists: a search over a long time, one day after the other, so that it never holds the
database for long. The same key from the same person never begins it twice.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import AppError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.services.semantic import TimeRange
from app.siem.boards import _search

logger = logging.getLogger("jobs")
MAX_RUNNING = 3  # of one person


class SearchJob(BaseModel):
    """Counts the matches of each day, and keeps when it was first and last."""

    model_config = ConfigDict(extra="forbid")
    kind: Literal["long_search"] = "long_search"
    title: str = Field(default="Search", min_length=1, max_length=120)
    query: str = Field(max_length=2000)
    start: AwareDatetime
    end: AwareDatetime

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        return _search(value)

    @model_validator(mode="after")
    def _order(self) -> "SearchJob":
        if not self.start < self.end or self.end - self.start > timedelta(days=1100):
            raise ValueError(
                "The period has to begin before it ends, and covers at most three years."
            )
        return self


_COLUMNS = (
    "id, kind, title, status, progress, result, problem, made_by, made_at, started_at, finished_at"
)


class JobService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    def start(self, data: SearchJob, actor: str, key: str = "") -> tuple[dict[str, Any], bool]:
        """The job, and whether it is a new one."""
        if key and (
            known := self.pg.one(
                f"SELECT {_COLUMNS} FROM jobs WHERE made_by = %s AND idempotency = %s", [actor, key]
            )
        ):
            return dict(known), False
        busy = self.pg.one(
            "SELECT count(*) AS n FROM jobs WHERE made_by = %s AND status IN ('queued', 'running') AND made_at > now() - interval '1 hour'",
            [actor],
        )
        if busy and busy["n"] >= MAX_RUNNING:
            raise ConflictError("Three of your jobs are running. Wait for one of them, or stop it.")
        row = self.pg.one(
            f"INSERT INTO jobs (kind, title, idempotency, made_by) VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING {_COLUMNS}",
            [data.kind, data.title, key or None, actor],
        )
        if row is None:
            return self.start(data, actor, key)
        return dict(row), True

    def get(self, job_id: UUID, actor: str) -> dict[str, Any]:
        """A job belongs to the person who began it."""
        row = self.pg.one(
            f"SELECT {_COLUMNS} FROM jobs WHERE id = %s AND made_by = %s", [job_id, actor]
        )
        if row is None:
            raise NotFoundError("This job does not exist.")
        return dict(row)

    def mine(self, actor: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.pg.all(
                f"SELECT {_COLUMNS} FROM jobs WHERE made_by = %s ORDER BY made_at DESC LIMIT 100",
                [actor],
            )
        ]

    def cancel(self, job_id: UUID, actor: str) -> dict[str, Any]:
        self.get(job_id, actor)
        if not self.pg.run(
            "UPDATE jobs SET stop_asked = true, status = CASE status WHEN 'queued' THEN 'cancelled' ELSE status END WHERE id = %s AND status IN ('queued', 'running')",
            [job_id],
        ):
            raise ConflictError("This job is over already.")
        return self.get(job_id, actor)

    def work(
        self,
        job_id: UUID,
        data: SearchJob,
        extent: Callable[[str, TimeRange], tuple[int, Any, Any]],
    ) -> None:
        if not self.pg.run(
            "UPDATE jobs SET status = 'running', started_at = now() WHERE id = %s AND status = 'queued'",
            [job_id],
        ):
            return
        days, total, first, last, at = [], 0, None, None, data.start
        try:
            while at < data.end:
                # Whole days in UTC, so that the numbers belong to the day whose name they have.
                midnight = at.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
                until = min(midnight + timedelta(days=1), data.end)
                count, low, high = extent(data.query, TimeRange(start=at, end=until))
                if count:
                    total += count
                    first, last = first or low, high
                    days.append({"day": at.astimezone(UTC).date().isoformat(), "events": count})
                at = until
                share = round(100 * (at - data.start) / (data.end - data.start))
                row = self.pg.one(
                    "UPDATE jobs SET progress = %s WHERE id = %s RETURNING stop_asked",
                    [min(99, share), job_id],
                )
                if row is None or row["stop_asked"]:
                    self.pg.run(
                        "UPDATE jobs SET status = 'cancelled', finished_at = now(), result = %s WHERE id = %s",
                        [
                            Jsonb(
                                {"events": total, "days": days, "searched_until": at.isoformat()}
                            ),
                            job_id,
                        ],
                    )
                    return
            result = {
                "query": data.query,
                "events": total,
                "days": days,
                "first": first.isoformat() if first else None,
                "last": last.isoformat() if last else None,
                "searched_until": data.end.isoformat(),
            }
            self.pg.run(
                "UPDATE jobs SET status = 'done', progress = 100, finished_at = now(), result = %s WHERE id = %s",
                [Jsonb(result), job_id],
            )
        except Exception as exc:
            problem = (
                exc.message if isinstance(exc, AppError) else "Something went wrong on the server."
            )
            logger.warning(
                "job_failed", extra={"job": str(job_id)}, exc_info=not isinstance(exc, AppError)
            )
            self.pg.run(
                "UPDATE jobs SET status = 'failed', problem = %s, finished_at = now() WHERE id = %s",
                [problem[:500], job_id],
            )

    def clean(self, now: datetime | None = None) -> int:
        """Ends what a restart broke off, and forgets old jobs."""
        self.pg.run(
            "UPDATE jobs SET status = 'failed', problem = 'A restart broke it off.', finished_at = now() WHERE status IN ('queued', 'running') AND coalesce(started_at, made_at) < now() - interval '6 hours'"
        )
        return self.pg.run(
            "DELETE FROM jobs WHERE made_at < %s", [(now or datetime.now(UTC)) - timedelta(days=30)]
        )
