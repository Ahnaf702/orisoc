"""What a tenant uses, how long the disks last, and who of the provider may look inside.

The forecast is a line through the last weeks. It needs two weeks of figures, gives a range and not
one day, and says when it does not know.
"""

import statistics
from datetime import UTC, date, datetime, timedelta
from itertools import pairwise
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, ConflictError
from app.core.postgres import Postgres
from app.services.store import Store

ENOUGH = 14  # days
COLUMNS = ("events", "raw_bytes", "stored_bytes", "alerts", "cases", "searches", "ai_requests",
           "ai_tokens", "ai_cost", "users")  # fmt: skip


class OversightPolicy(BaseModel):
    """Whether people of the provider need a grant of this tenant before they look inside."""

    model_config = ConfigDict(extra="forbid")
    needs_grant: bool = False


class GrantInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    supervisor: str = Field(min_length=3, max_length=254)
    reason: str = Field(min_length=5, max_length=1000)
    hours: int = Field(default=8, ge=1, le=24 * 30)


class UsageService:
    def __init__(self, pg: Postgres, db: Database) -> None:
        self.pg, self.db = pg, db
        self.policies = Store(pg, "oversight_policy", OversightPolicy, "rule")

    # --- usage ---

    def collect(self, day: date) -> dict[str, Any]:
        """One day. Running it again replaces the row, so nothing counts twice."""
        start = datetime(day.year, day.month, day.day, tzinfo=UTC)
        span = {"a": start, "b": start + timedelta(days=1)}
        kind = "DateTime64(3, 'UTC')"
        events, raw = self.db.query(
            f"SELECT count(), sum(length(raw)) FROM {self.db.analytics}.security_events "
            f"WHERE received_at >= {{a:{kind}}} AND received_at < {{b:{kind}}}", span,
            account="rw").rows[0]  # fmt: skip
        stored = self.db.query(
            "SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND database IN {d:Array(String)}",
            {"d": [self.db.analytics, self.db.app]}, account="rw").rows[0][0]  # fmt: skip
        alerts = self.db.query(
            f"SELECT uniqExact(id) FROM {self.db.app}.alerts WHERE created_at >= {{a:{kind}}} "
            f"AND created_at < {{b:{kind}}}", span, account="rw").rows[0][0]  # fmt: skip
        searches, users = self.db.query(
            f"SELECT countIf(action LIKE 'assistant.%' OR action IN ('log.view', 'export.logs')), "
            f"uniqExactIf(actor_email, NOT startsWith(actor_email, 'token:')) FROM {self.db.app}.audit_log "
            f"WHERE ts >= {{a:{kind}}} AND ts < {{b:{kind}}}", span, account="rw").rows[0]  # fmt: skip
        cases = self.pg.one(
            "SELECT count(*) AS n FROM cases WHERE created_at >= %(a)s AND created_at < %(b)s", span
        )
        ai = self.pg.one(
            "SELECT count(*) AS n, coalesce(sum(tokens_in + tokens_out), 0) AS t, coalesce(sum(cost), 0) AS c "
            "FROM ai_log WHERE duration_ms > 0 AND ts >= %(a)s AND ts < %(b)s", span)  # fmt: skip
        values = {"events": int(events), "raw_bytes": int(raw or 0), "stored_bytes": int(stored or 0),
                  "alerts": int(alerts), "cases": cases["n"] if cases else 0, "searches": int(searches),
                  "ai_requests": ai["n"] if ai else 0, "ai_tokens": int(ai["t"]) if ai else 0,
                  "ai_cost": ai["c"] if ai else 0, "users": int(users)}  # fmt: skip
        self.pg.run(
            f"INSERT INTO usage_daily (day, {', '.join(COLUMNS)}) VALUES (%(day)s, "
            f"{', '.join(f'%({c})s' for c in COLUMNS)}) ON CONFLICT (tenant, day) DO UPDATE SET "
            f"{', '.join(f'{c} = excluded.{c}' for c in COLUMNS)}", {**values, "day": day})  # fmt: skip
        return values

    def follow(self) -> int:
        """Days that are over and have no row yet, and today so far."""
        today = datetime.now(UTC).date()
        known = {r["day"] for r in self.pg.all(
            "SELECT day FROM usage_daily WHERE day > current_date - 8 AND day < current_date")}  # fmt: skip
        days = [
            today - timedelta(days=b)
            for b in range(7, 0, -1)
            if today - timedelta(days=b) not in known
        ]
        # Yesterday once more: its row can be from before its end.
        for day in sorted({*days, today - timedelta(days=1), today}):
            self.collect(day)
        return len(days)

    def days(self, count: int = 90) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            f"SELECT day, {', '.join(COLUMNS)} FROM usage_daily WHERE day > current_date - %s::int ORDER BY day",
            [count])]  # fmt: skip

    def month(self, year: int, month: int) -> dict[str, Any]:
        row = self.pg.one(
            "SELECT count(*) AS days, coalesce(sum(events), 0) AS events, coalesce(sum(raw_bytes), 0) AS raw_bytes, "
            "coalesce(max(stored_bytes), 0) AS stored_bytes, coalesce(sum(alerts), 0) AS alerts, "
            "coalesce(sum(cases), 0) AS cases, coalesce(sum(ai_requests), 0) AS ai_requests, "
            "coalesce(sum(ai_tokens), 0) AS ai_tokens, coalesce(sum(ai_cost), 0) AS ai_cost FROM usage_daily "
            "WHERE extract(year FROM day) = %s AND extract(month FROM day) = %s", [year, month])  # fmt: skip
        return dict(row or {})

    # --- forecast ---

    def disks(self) -> tuple[int, int]:
        row = self.db.query("SELECT sum(free_space), sum(total_space) FROM system.disks WHERE type = 'Local'",
                            account="rw").rows[0]  # fmt: skip
        return int(row[0] or 0), int(row[1] or 0)

    def forecast(self) -> dict[str, Any]:
        free, total = self.disks()
        return {**forecast([(r["day"], r["stored_bytes"]) for r in self.days(60)][:-1], free),
                "free_bytes": free, "total_bytes": total}  # fmt: skip

    # --- people of the provider ---

    def needs_grant(self) -> bool:
        found = self.policies.named("default")
        return bool(found and found.data.needs_grant)

    def set_policy(self, data: OversightPolicy, actor: str) -> None:
        found = self.policies.named("default")
        if found:
            self.policies.update(found.id, "default", data, actor)
        else:
            self.policies.create("default", data, actor)

    def grant(self, data: GrantInput, actor: str) -> dict[str, Any]:
        row = self.pg.one(
            "INSERT INTO oversight_grants (supervisor, reason, granted_by, ends_at) VALUES "
            "(%s, %s, %s, now() + make_interval(hours => %s)) RETURNING id, supervisor, reason, granted_by, "
            "granted_at, ends_at, ended_at", [data.supervisor.lower(), data.reason, actor, data.hours])  # fmt: skip
        return dict(row or {})

    def grants(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT id, supervisor, reason, granted_by, granted_at, ends_at, ended_at FROM oversight_grants "
            "ORDER BY granted_at DESC LIMIT 200")]  # fmt: skip

    def end_grant(self, grant_id: UUID) -> None:
        if not self.pg.run("UPDATE oversight_grants SET ended_at = now() WHERE id = %s AND ended_at IS NULL "
                           "AND ends_at > now()", [grant_id]):  # fmt: skip
            raise ConflictError("This grant is over already.")

    def may_look(self, supervisor: str) -> bool:
        if not self.needs_grant():
            return True
        return self.pg.one("SELECT 1 AS x FROM oversight_grants WHERE supervisor = %s AND ended_at IS NULL "
                           "AND ends_at > now() LIMIT 1", [supervisor.lower()]) is not None  # fmt: skip


def forecast(points: list[tuple[date, int]], free: int) -> dict[str, Any]:
    """In how many days the free space is used. The middle of all daily steps is not moved by one day
    on which much was deleted or imported. The range is between a fast and a slow day."""
    if len(points) < ENOUGH:
        return {
            "state": "unknown",
            "why": f"It needs {ENOUGH} days of figures, and there are {len(points)}.",
        }
    steps = [(b[1] - a[1]) / max(1, (b[0] - a[0]).days) for a, b in pairwise(points)]
    middle = statistics.median(steps)
    quarter = statistics.quantiles(steps, n=4)
    if quarter[2] <= 0:
        return {
            "state": "stable",
            "bytes_a_day": round(middle),
            "why": "The stored data does not grow.",
        }
    found: dict[str, Any] = {"state": "grows", "bytes_a_day": round(middle), "days_of_figures": len(points),
                             "earliest_days": int(free / quarter[2])}  # fmt: skip
    found["likely_days"] = int(free / middle) if middle > 0 else None
    found["latest_days"] = int(free / quarter[0]) if quarter[0] > 0 else None
    return found


def check_month(value: str) -> tuple[int, int]:
    try:
        found = datetime.strptime(value, "%Y-%m")  # a month has no time zone
    except ValueError as exc:
        raise BadRequestError("Write the month as 2027-01.") from exc
    return found.year, found.month
