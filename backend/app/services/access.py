"""Who may do what for how long: more rights for a limited time, regular reviews of accounts and
tokens, and what a person can see of the logs and the cases.

Nobody decides about their own rights. Accounts of one person are linked, so a second account does
not help either.
"""

import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Store
from app.services.users import PERMISSIONS, Permission, User
from app.siem.alerts import ENTITY_FIELDS
from app.siem.query import is_source_field
from app.siem.schema import FIELDS

CACHE_SECONDS = 5.0
# What works for somebody who sees only a part of the logs. Everything else is made from all logs.
WITHIN_A_SCOPE: frozenset[Permission] = frozenset({
    "logs:read", "exports:read", "views:write", "cases:read", "response:read",
})  # fmt: skip


class ElevationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    permissions: list[Permission] = Field(min_length=1, max_length=len(PERMISSIONS))
    reason: str = Field(min_length=10, max_length=1000)
    ticket: str = Field(min_length=1, max_length=120)
    minutes: int = Field(default=60, ge=5, le=1440)


class Elevation(BaseModel):
    id: UUID
    user_id: UUID
    email: str
    permissions: list[str]
    reason: str
    ticket: str
    minutes: int
    status: Literal["waiting", "active", "rejected", "ended", "expired"]
    requested_at: datetime
    decided_by: str
    decided_at: datetime | None
    ends_at: datetime | None
    ended_by: str
    reviewed_by: str
    reviewed_at: datetime | None
    review_note: str


class AccessService:
    """Elevation and the links between the accounts of a person."""

    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    # --- persons ---

    def link(self, user_id: UUID, person: str, actor: str) -> None:
        if not person:
            self.pg.run("DELETE FROM account_links WHERE user_id = %s", [user_id])
            return
        self.pg.run(
            "INSERT INTO account_links (user_id, person, added_by) VALUES (%s, %s, %s) "
            "ON CONFLICT (tenant, user_id) DO UPDATE SET person = excluded.person, "
            "added_by = excluded.added_by, added_at = now()", [user_id, person, actor])  # fmt: skip

    def links(self) -> dict[str, str]:
        return {str(r["user_id"]): r["person"]
                for r in self.pg.all("SELECT user_id, person FROM account_links")}  # fmt: skip

    def same_person(self, one: UUID, other: UUID) -> bool:
        if one == other:
            return True
        links = self.links()
        return bool(links.get(str(one))) and links.get(str(one)) == links.get(str(other))

    # --- more rights for a time ---

    def request(self, data: ElevationInput, user: User, has: frozenset[Permission]) -> Elevation:
        if "tenants:manage" in data.permissions:
            raise BadRequestError("This right belongs to the administrators of the first tenant.")
        wanted = sorted(set(data.permissions) - has)
        if not wanted:
            raise BadRequestError("You have these rights already.")
        row = self.pg.one(
            "INSERT INTO elevations (user_id, email, permissions, reason, ticket, minutes) "
            "VALUES (%s, %s, %s, %s, %s, %s) RETURNING *",
            [user.id, user.email, wanted, data.reason, data.ticket, data.minutes])  # fmt: skip
        return self._read(row)

    @staticmethod
    def _read(row: dict[str, Any] | None) -> Elevation:
        if row is None:
            raise NotFoundError("This request does not exist.")
        return Elevation(**{k: v for k, v in row.items() if k != "tenant"})

    def elevation(self, elevation_id: UUID) -> Elevation:
        return self._read(self.pg.one("SELECT * FROM elevations WHERE id = %s", [elevation_id]))

    def elevations(self, user_id: UUID | None = None) -> list[Elevation]:
        self.expire()
        rows = self.pg.all(
            "SELECT * FROM elevations WHERE %(u)s::uuid IS NULL OR user_id = %(u)s "
            "ORDER BY requested_at DESC LIMIT 500", {"u": user_id})  # fmt: skip
        return [self._read(r) for r in rows]

    def decide(
        self, elevation_id: UUID, approver: User, has: frozenset[Permission], *, approve: bool
    ) -> Elevation:
        found = self.elevation(elevation_id)
        if self.same_person(found.user_id, approver.id):
            raise ForbiddenError("Somebody else has to decide about your rights.")
        if approve and not set(found.permissions) <= has:
            raise ForbiddenError("You cannot give rights that you do not have.")
        row = self.pg.one(
            "UPDATE elevations SET status = %(s)s, decided_by = %(a)s, decided_at = now(), "
            "ends_at = CASE WHEN %(ok)s THEN now() + make_interval(mins => minutes) END "
            "WHERE id = %(id)s AND status = 'waiting' "
            # A request that nobody looked at for a day has lost its reason.
            "AND requested_at > now() - interval '1 day' RETURNING *",
            {"s": "active" if approve else "rejected", "a": approver.email, "ok": approve,
             "id": elevation_id},
        )  # fmt: skip
        if row is None:
            raise ConflictError("This request was decided already, or it is older than a day.")
        return self._read(row)

    def end(self, elevation_id: UUID, actor: str, user_id: UUID | None = None) -> Elevation:
        """Before its time. People can always give back their own."""
        row = self.pg.one(
            "UPDATE elevations SET status = 'ended', ends_at = now(), ended_by = %(a)s "
            "WHERE id = %(id)s AND status = 'active' AND (%(u)s::uuid IS NULL OR user_id = %(u)s) "
            "RETURNING *", {"a": actor, "id": elevation_id, "u": user_id})  # fmt: skip
        if row is None:
            raise ConflictError("This is not active, or it is not yours.")
        return self._read(row)

    def review(self, elevation_id: UUID, reviewer: User, note: str) -> Elevation:
        """Somebody looked at what was done with the rights."""
        found = self.elevation(elevation_id)
        if self.same_person(found.user_id, reviewer.id):
            raise ForbiddenError("Somebody else has to look at what you did.")
        row = self.pg.one(
            "UPDATE elevations SET reviewed_by = %s, reviewed_at = now(), review_note = %s "
            "WHERE id = %s AND status IN ('ended', 'expired') RETURNING *",
            [reviewer.email, note, elevation_id])  # fmt: skip
        if row is None:
            raise ConflictError("It can be reviewed after it ended.")
        return self._read(row)

    def active(self, user_id: UUID) -> tuple[frozenset[Permission], datetime | None]:
        """The clock of the database decides, so no process can hold on to a right."""
        rows = self.pg.all(
            "SELECT permissions, ends_at FROM elevations WHERE user_id = %s AND status = 'active' "
            "AND ends_at > now()", [user_id])  # fmt: skip
        known = {p for r in rows for p in r["permissions"]} & set(PERMISSIONS)
        first = min((r["ends_at"] for r in rows), default=None)
        return frozenset(known) - {"tenants:manage"}, first

    def expire(self) -> int:
        return self.pg.run(
            "UPDATE elevations SET status = 'expired' WHERE (status = 'active' AND ends_at <= now()) "
            "OR (status = 'waiting' AND requested_at <= now() - interval '1 day')")  # fmt: skip

    # --- reviews of accounts and tokens ---

    def start_review(
        self, title: str, days: int, accounts: list[dict[str, Any]], tokens: list[dict[str, Any]],
        actor: str,
    ) -> UUID:  # fmt: skip
        """Keeps what was true when the review began, so later changes do not rewrite it."""
        with self.pg.tx() as c:
            row = c.execute(
                "INSERT INTO access_reviews (title, due_at, created_by) VALUES "
                "(%s, now() + make_interval(days => %s), %s) RETURNING id",
                [title, days, actor],
            ).fetchone()
            assert row is not None  # noqa: S101
            c.executemany(
                "INSERT INTO access_review_items (review_id, kind, subject_id, subject, role, facts) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                [[row["id"], kind, i["id"], i["subject"], i["role"], Json(i["facts"])]
                 for kind, items in (("account", accounts), ("token", tokens)) for i in items],
            )  # fmt: skip
        found: UUID = row["id"]
        return found

    def reviews(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT r.id, r.title, r.due_at, r.created_by, r.created_at, r.closed_by, r.closed_at, "
            "count(i.id) AS items, count(i.id) FILTER (WHERE i.decision = '') AS open, "
            "count(i.id) FILTER (WHERE i.decision = 'remove') AS removed FROM access_reviews r "
            "LEFT JOIN access_review_items i ON i.review_id = r.id GROUP BY r.id "
            "ORDER BY r.created_at DESC LIMIT 100")]  # fmt: skip

    def items(self, review_id: UUID) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT id, kind, subject_id, subject, role, facts, decision, note, decided_by, "
            "decided_at, done FROM access_review_items WHERE review_id = %s "
            "ORDER BY kind, subject", [review_id])]  # fmt: skip

    def decide_item(
        self, item_id: UUID, reviewer: User, decision: Literal["keep", "remove"], note: str
    ) -> dict[str, Any]:
        item = self.pg.one(
            "SELECT i.*, r.closed_at FROM access_review_items i JOIN access_reviews r "
            "ON r.id = i.review_id WHERE i.id = %s", [item_id])  # fmt: skip
        if item is None:
            raise NotFoundError("This entry does not exist.")
        if item["closed_at"]:
            raise ConflictError("This review is closed.")
        if item["done"]:
            raise ConflictError("This was removed already.")
        if item["kind"] == "account" and self.same_person(item["subject_id"], reviewer.id):
            raise ForbiddenError("Somebody else has to decide about your account.")
        if decision == "keep" and not note.strip():
            raise BadRequestError("Say why this access is still needed.")
        self.pg.run(
            "UPDATE access_review_items SET decision = %s, note = %s, decided_by = %s, "
            "decided_at = now() WHERE id = %s", [decision, note, reviewer.email, item_id])  # fmt: skip
        return dict(item)

    def item_done(self, item_id: UUID) -> None:
        self.pg.run("UPDATE access_review_items SET done = true WHERE id = %s", [item_id])

    def close_review(self, review_id: UUID, actor: str) -> None:
        row = self.pg.one(
            "SELECT count(*) FILTER (WHERE decision = '') AS open, "
            "count(*) FILTER (WHERE decision = 'remove' AND NOT done) AS undone "
            "FROM access_review_items WHERE review_id = %s", [review_id])  # fmt: skip
        if row and (row["open"] or row["undone"]):
            raise ConflictError(f"{row['open']} entries have no decision, and {row['undone']} are not "
                                "removed yet.")  # fmt: skip
        if not self.pg.run(
            "UPDATE access_reviews SET closed_by = %s, closed_at = now() WHERE id = %s "
            "AND closed_at IS NULL", [actor, review_id],
        ):  # fmt: skip
            raise ConflictError("This review is closed or does not exist.")


# --- what a person can see -----------------------------------------------------------------------


class Scope(BaseModel):
    """Limits what some people see of the logs."""

    model_config = ConfigDict(extra="forbid")
    users: list[str] = Field(default_factory=list, max_length=500)  # email addresses
    roles: list[str] = Field(default_factory=list, max_length=50)
    sources: list[str] = Field(default_factory=list, max_length=500)  # empty: all of them
    hidden: list[str] = Field(default_factory=list, max_length=60)  # fields

    @field_validator("hidden")
    @classmethod
    def _hidden(cls, values: list[str]) -> list[str]:
        keep = {"timestamp", "received_at", "event_id", "source_name", "source_type"}
        for value in values:
            if value in keep or not (value in FIELDS or value == "raw" or is_source_field(value)):
                raise ValueError(f"{value} cannot be hidden")
        # The original holds every field, so hiding one in the columns alone hides nothing.
        return sorted({*values, "raw"} if values else set(values))

    @field_validator("users")
    @classmethod
    def _users(cls, values: list[str]) -> list[str]:
        return [v.strip().lower() for v in values]


class Compartment(BaseModel):
    """Cases that only these people can open."""

    model_config = ConfigDict(extra="forbid")
    members: list[str] = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=500)

    @field_validator("members")
    @classmethod
    def _members(cls, values: list[str]) -> list[str]:
        return [v.strip().lower() for v in values]


@dataclass(frozen=True)
class View:
    """What is different for one person. An empty one is the ordinary view."""

    sources: tuple[str, ...] | None = None  # None: all
    hidden: tuple[str, ...] = ()
    compartments: tuple[str, ...] = ()  # that the person is not in

    @property
    def limits_logs(self) -> bool:
        return self.sources is not None or bool(self.hidden)

    @property
    def is_ordinary(self) -> bool:
        return not self.limits_logs and not self.compartments

    def allowed(self, permissions: frozenset[Permission]) -> frozenset[Permission]:
        """Alerts, dashboards, answers and reports are made from all logs, and show values of any
        field. So with a limit on the logs they are not available, instead of being half safe."""
        if self.sources is None and not any(
            h in ENTITY_FIELDS or h == "message" or h.startswith("fields.") for h in self.hidden
        ):
            return permissions
        return permissions & WITHIN_A_SCOPE


@dataclass
class _Known:
    at: float = 0
    scopes: list[Scope] = field(default_factory=list)
    compartments: dict[str, list[str]] = field(default_factory=dict)


class ViewService:
    def __init__(self, pg: Postgres) -> None:
        self.scopes = Store(pg, "scope", Scope, "scope")
        self.compartments = Store(pg, "compartment", Compartment, "compartment")
        self._known = _Known()
        self._lock = threading.Lock()

    def changed(self) -> None:
        self._known = _Known()

    def _read(self) -> _Known:
        with self._lock:
            if not self._known.at or time.monotonic() - self._known.at > CACHE_SECONDS:
                self._known = _Known(
                    time.monotonic(), [r.data for r in self.scopes.all()],
                    {r.name: r.data.members for r in self.compartments.all()},
                )  # fmt: skip
            return self._known

    def of(self, user: User) -> View:
        """Several scopes add up: a source has to be in all of them, and a field hidden in one is
        hidden. A token counts as its name, and is in no compartment unless it is a member."""
        known, email = self._read(), user.email.lower()
        sources: set[str] | None = None
        hidden: set[str] = set()
        for scope in known.scopes:
            if email in scope.users or user.role in scope.roles:
                if scope.sources:
                    found = set(scope.sources)
                    sources = found if sources is None else sources & found
                hidden |= set(scope.hidden)
        outside = sorted(n for n, members in known.compartments.items() if email not in members)
        return View(None if sources is None else tuple(sorted(sources)), tuple(sorted(hidden)),
                    tuple(outside))  # fmt: skip


# --- large exports -------------------------------------------------------------------------------


class ExportPolicy(BaseModel):
    """Exports that need a second person."""

    model_config = ConfigDict(extra="forbid")
    records: int = Field(default=0, ge=0, le=100_000_000)  # from this many on. 0: never
    sources: list[str] = Field(default_factory=list, max_length=200)  # always, for these


class ExportService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg
        self.store = Store(pg, "export_policy", ExportPolicy, "rule for exports")

    def policy(self) -> ExportPolicy:
        found = self.store.named("default")
        return found.data if found else ExportPolicy()

    def save(self, data: ExportPolicy, actor: str) -> ExportPolicy:
        found = self.store.named("default")
        if found:
            return self.store.update(found.id, "default", data, actor).data
        return self.store.create("default", data, actor).data

    def needs_approval(self, records: int, sources: set[str]) -> bool:
        policy = self.policy()
        return bool(policy.records and records >= policy.records) or bool(
            sources & set(policy.sources)
        )

    def ask(
        self, query: str, start: datetime, end: datetime, records: int, reason: str, user: User
    ) -> UUID:
        row = self.pg.one(
            "INSERT INTO export_requests (what, query, from_ts, to_ts, records, reason, requested_by) "
            "VALUES ('logs', %s, %s, %s, %s, %s, %s) RETURNING id",
            [query, start, end, records, reason, user.email])  # fmt: skip
        assert row is not None  # noqa: S101
        found: UUID = row["id"]
        return found

    def all(self) -> list[dict[str, Any]]:
        self.pg.run("UPDATE export_requests SET status = 'expired' WHERE status IN ('waiting', "
                    "'approved') AND requested_at < now() - interval '1 day'")  # fmt: skip
        return [dict(r) for r in self.pg.all(
            "SELECT id, what, query, from_ts, to_ts, records, reason, status, requested_by, "
            "requested_at, decided_by, decided_at, watermark FROM export_requests "
            "ORDER BY requested_at DESC LIMIT 200")]  # fmt: skip

    def decide(
        self, request_id: UUID, approver: User, *, approve: bool, is_same: bool
    ) -> dict[str, Any]:
        if is_same:
            raise ForbiddenError("Somebody else has to approve your export.")
        row = self.pg.one(
            "UPDATE export_requests SET status = %s, decided_by = %s, decided_at = now() "
            "WHERE id = %s AND status = 'waiting' AND requested_at > now() - interval '1 day' "
            "RETURNING id, requested_by, records, status",
            ["approved" if approve else "rejected", approver.email, request_id])  # fmt: skip
        if row is None:
            raise ConflictError("This request was decided already, or it is older than a day.")
        return dict(row)

    def use(self, request_id: UUID, query: str, start: datetime, end: datetime, user: User) -> str:
        """Exactly what was approved, once, by the person who asked. Returns the watermark."""
        mark = f"{str(request_id)[:8]}-{datetime.now(UTC):%Y%m%d%H%M%S}-{user.email}"
        row = self.pg.one(
            "UPDATE export_requests SET status = 'used', watermark = %s WHERE id = %s "
            "AND status = 'approved' AND requested_by = %s AND query = %s AND from_ts = %s "
            "AND to_ts = %s AND decided_at > now() - interval '1 day' RETURNING id",
            [mark, request_id, user.email, query, start, end])  # fmt: skip
        if row is None:
            raise ForbiddenError("This export is not approved, or something else was approved.")
        return mark


# --- auditors ------------------------------------------------------------------------------------


class Engagement(BaseModel):
    """An audit: who may read the evidence of which period, and until when."""

    model_config = ConfigDict(extra="forbid")
    auditors: list[str] = Field(min_length=1, max_length=20)
    firm: str = Field(default="", max_length=200)
    period_start: datetime
    period_end: datetime
    access_until: datetime

    @field_validator("auditors")
    @classmethod
    def _auditors(cls, values: list[str]) -> list[str]:
        return [v.strip().lower() for v in values]


def engagements(pg: Postgres, email: str) -> list[Engagement]:
    """Those that run now and name this person."""
    now = datetime.now(UTC)
    return [r.data for r in Store(pg, "engagement", Engagement, "engagement").all()
            if email.lower() in r.data.auditors and r.data.access_until > now]  # fmt: skip


def engagement_end(pg: Postgres, email: str) -> datetime | None:
    return max((e.access_until for e in engagements(pg, email)), default=None)


def quiet_since(last_used: datetime | None, created_at: datetime, days: int = 60) -> bool:
    """For a review: has nobody used this for a long time?"""
    return (last_used or created_at) < datetime.now(UTC) - timedelta(days=days)
