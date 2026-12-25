"""Tenants: names, limits, and the databases and accounts that keep them apart.

Every tenant has two ClickHouse databases and its own four accounts. The accounts of one tenant
have no rights in the databases of another, so a mistake in a query cannot cross the border. In
PostgreSQL, row-level security does the same job.
"""

import re
import threading
import time
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.clickhouse import Account, Database
from app.core.config import ClickHouseSettings
from app.core.errors import ConflictError, NotFoundError

DEFAULT = "default"
SLUG = r"^[a-z][a-z0-9_]{1,19}$"
_SCOPED = ("analytics_db", "app_db", "clickhouse_rw_user", "clickhouse_ro_user",
           "clickhouse_ai_user", "clickhouse_ingest_user")  # fmt: skip
Status = Literal["pending", "active", "suspended"]


def scoped[S: ClickHouseSettings](settings: S, slug: str) -> S:
    """The settings with the databases and accounts of one tenant."""
    if slug == DEFAULT:
        return settings
    if not re.match(SLUG, slug):
        raise ValueError(f"{slug!r} is not a tenant name")
    return settings.model_copy(update={f: f"{getattr(settings, f)}_{slug}" for f in _SCOPED})


class TenantUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80)]
    eps_limit: int = Field(default=0, ge=0, le=1_000_000)  # 0 means no limit
    status: Status = "active"


class TenantInput(TenantUpdate):
    slug: Annotated[str, StringConstraints(pattern=SLUG)]


class Tenant(TenantInput):
    updated_by: str = "system"
    updated_at: datetime | None = None


_COLUMNS = ["slug", "name", "status", "eps_limit", "settings", "updated_by", "updated_at",
            "version"]  # fmt: skip


class TenantService:
    """The registry. It lives in the database of the first tenant."""

    CACHE_SECONDS = 10.0

    def __init__(self, control: Database, account: Account = "rw") -> None:
        self.db = control
        self.account = account
        self.table = f"{control.app}.tenants"
        self._lock = threading.Lock()
        self._cache: tuple[float, dict[str, Tenant]] = (0.0, {})

    def by_slug(self, *, fresh: bool = False) -> dict[str, Tenant]:
        read_at, known = self._cache
        if known and not fresh and time.monotonic() - read_at < self.CACHE_SECONDS:
            return known
        rows = self.db.query(
            "SELECT slug, name, status, eps_limit, updated_by, updated_at "
            f"FROM {self.table} FINAL WHERE status != 'removed' ORDER BY slug",
            account=self.account,
        ).dicts()
        found = {DEFAULT: Tenant.model_construct(slug=DEFAULT, name="Default", status="active",
                                                 eps_limit=0)}  # fmt: skip
        found |= {row["slug"]: Tenant.model_construct(**row) for row in rows}
        self._cache = (time.monotonic(), found)
        return found

    def active(self) -> list[Tenant]:
        return [t for t in self.by_slug().values() if t.status == "active"]

    def get(self, slug: str) -> Tenant:
        if found := self.by_slug().get(slug):
            return found
        raise NotFoundError("This tenant does not exist.")

    def register(self, data: TenantInput, actor: str) -> Tenant:
        """New tenants wait until the migration job has created their databases."""
        with self._lock:
            if data.slug in self.by_slug(fresh=True):
                raise ConflictError("A tenant with this short name already exists.")
            return self._write(data.model_copy(update={"status": "pending"}), actor)

    def update(self, slug: str, data: TenantUpdate, actor: str) -> Tenant:
        with self._lock:
            current = self.by_slug(fresh=True).get(slug)
            if current is None:
                raise NotFoundError("This tenant does not exist.")
            if current.status == "pending" and data.status != "pending":
                raise ConflictError("The databases of this tenant do not exist yet.")
            if slug == DEFAULT and data.status != "active":
                raise ConflictError("The first tenant holds the registry and cannot be suspended.")
            return self._write(TenantInput(slug=slug, **data.model_dump()), actor)

    def activate(self, slug: str) -> None:
        tenant = self.by_slug(fresh=True)[slug]
        self._write(TenantInput(slug=slug, name=tenant.name, eps_limit=tenant.eps_limit,
                                status="active"), "migrate")  # fmt: skip

    def mark_removed(self, slug: str, actor: str) -> None:
        self._insert([slug, slug, "removed", 0, "{}", actor])

    def _write(self, data: TenantInput, actor: str) -> Tenant:
        self._insert([data.slug, data.name, data.status, data.eps_limit, "{}", actor])
        return self.by_slug(fresh=True)[data.slug]

    def _insert(self, values: list[object]) -> None:
        self.db.insert(self.table, [[*values, datetime.now(UTC), time.time_ns()]], _COLUMNS)
        self._cache = (0.0, {})


class RateLimit:
    """A token bucket that holds ten seconds of the allowance, so short bursts pass."""

    BURST_SECONDS = 10

    def __init__(self, per_second: int) -> None:
        self.per_second = per_second
        self._tokens = float(per_second * self.BURST_SECONDS)
        self._at = time.monotonic()
        self._lock = threading.Lock()

    def set(self, per_second: int) -> None:
        if per_second != self.per_second:
            self.per_second = per_second
            self._tokens = float(per_second * self.BURST_SECONDS)

    def allow(self, count: int = 1) -> bool:
        if not self.per_second:
            return True
        with self._lock:
            now = time.monotonic()
            most = self.per_second * self.BURST_SECONDS
            self._tokens = min(most, self._tokens + (now - self._at) * self.per_second)
            self._at = now
            # A request larger than the bucket passes when the bucket is full, and then empties it.
            if self._tokens < min(count, most):
                return False
            self._tokens -= count
            return True
