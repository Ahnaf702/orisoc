"""Lists of values that searches and rules can name, such as user:@leavers.

People fill a list, and rules can: when one raises an alert, its user or address goes on the list
for some time. Entries are only ever added, with the time from which and until which they count. So a
search over a past week finds the list as it was in that week, and a rule that runs again over the
same events decides the same.
"""

import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Record, Store
from app.siem.alerts import ENTITY_FIELDS, Alert

NAME = r"^[a-z][a-z0-9_]{1,39}$"
FOREVER = datetime(2099, 1, 1, tzinfo=UTC)
MAX_ENTRIES = 200_000
_COLUMNS = ["list", "value", "added_at", "expires_at", "origin", "note", "is_deleted", "version"]


class ListDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(default="", max_length=500)
    # When one of these rules raises an alert, the values of this field go on the list.
    rules: list[str] = Field(default_factory=list, max_length=50)
    take: str = "user"
    hours: int = Field(default=0, ge=0, le=24 * 730)  # how long an entry counts. 0: until removed

    @field_validator("take")
    @classmethod
    def _take(cls, value: str) -> str:
        if value not in ENTITY_FIELDS:
            raise ValueError(f"alerts do not keep {value}. Use one of {', '.join(ENTITY_FIELDS)}")
        return value


class ListInput(ListDefinition):
    name: str = Field(pattern=NAME)


class EntryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    values: list[str] = Field(min_length=1, max_length=10_000)
    hours: int | None = Field(default=None, ge=0, le=24 * 730)
    note: str = Field(default="", max_length=300)


class Entry(BaseModel):
    value: str
    added_at: datetime
    expires_at: datetime | None
    origin: str
    note: str
    state: Literal["active", "expired"]


class ListService:
    def __init__(self, pg: Postgres, db: Database) -> None:
        self.db = db
        self.store = Store(pg, "list", ListDefinition, "list")
        self.table = f"{db.app}.list_entries"

    def all(self) -> list[dict[str, Any]]:
        counts = dict(self.db.query(
            f"SELECT list, uniqExact(value) FROM {self.table} FINAL WHERE NOT is_deleted "
            "AND expires_at > now64(3) GROUP BY list", account="rw").rows)  # fmt: skip
        return [{**r.model_dump(), "entries": int(counts.get(r.name, 0))} for r in self.store.all()]

    def save(self, data: ListInput, actor: str, record_id: UUID | None = None) -> Any:
        definition = ListDefinition(**data.model_dump(exclude={"name"}))
        if record_id is None:
            return self.store.create(data.name, definition, actor)
        if self.store.get(record_id).name != data.name:
            raise BadRequestError("Rules use the name of a list, so it cannot change.")
        return self.store.update(record_id, data.name, definition, actor)

    def _named(self, name: str) -> Record[ListDefinition]:
        found = self.store.named(name)
        if found is None:
            raise NotFoundError("This list does not exist.")
        return found

    def add(
        self, name: str, values: Iterable[str], *, origin: str, note: str = "",
        hours: int | None = None, at: datetime | None = None,
    ) -> int:  # fmt: skip
        definition = self._named(name).data
        at = at or datetime.now(UTC)
        keep = definition.hours if hours is None else hours
        until = at + timedelta(hours=keep) if keep else FOREVER
        clean = sorted({v.strip().lower()[:500] for v in values if v.strip()})
        if not clean:
            return 0
        row = self.db.query(
            f"SELECT count() FROM {self.table} WHERE list = {{n:String}} AND expires_at > now64(3)",
            {"n": name}, account="rw",
        ).rows[0]  # fmt: skip
        if int(row[0]) + len(clean) > MAX_ENTRIES:
            raise BadRequestError(f"A list holds at most {MAX_ENTRIES:,} values.")
        version = time.time_ns()
        # The same alert twice gives the same key, so it stays one entry.
        self.db.insert(self.table, [[name, v, at, until, origin, note, False, version]
                                    for v in clean], _COLUMNS)  # fmt: skip
        return len(clean)

    def remove(self, name: str, values: Iterable[str], actor: str) -> int:
        """From now on. In the past the values stay on the list, because they were."""
        wanted = [v.strip().lower() for v in values]
        rows = self.db.query(
            f"SELECT value, added_at, origin, note FROM {self.table} FINAL WHERE list = {{n:String}} "
            "AND value IN {v:Array(String)} AND NOT is_deleted AND expires_at > now64(3)",
            {"n": name, "v": wanted}, account="rw",
        ).rows  # fmt: skip
        now, version = datetime.now(UTC), time.time_ns()
        if rows:
            self.db.insert(self.table, [
                [name, value, added, now, origin, f"{note} Removed by {actor}.".strip(), False, version]
                for value, added, origin, note in rows], _COLUMNS)  # fmt: skip
        return len(rows)

    def entries(self, name: str, *, at: datetime | None = None, limit: int = 1000) -> list[Entry]:
        self._named(name)
        moment = at or datetime.now(UTC)
        rows = self.db.query(
            f"SELECT value, added_at, expires_at, origin, note FROM {self.table} FINAL "
            "WHERE list = {n:String} AND NOT is_deleted AND added_at <= {t:DateTime64(3, 'UTC')} "
            "ORDER BY expires_at > {t:DateTime64(3, 'UTC')} DESC, added_at DESC LIMIT {l:UInt32}",
            {"n": name, "t": moment, "l": limit}, account="rw",
        ).rows  # fmt: skip
        return [Entry(value=v, added_at=a, expires_at=None if e.year == 2099 else e, origin=o,
                      note=n, state="active" if e > moment else "expired")
                for v, a, e, o, n in rows]  # fmt: skip

    def follow(self, created: Iterable[Alert], codes: dict[UUID, str]) -> int:
        """Puts what rules found on their lists, with the time of the event and not of the run."""
        alerts = list(created)
        count = 0
        for record in self.store.all() if alerts else []:
            for alert in alerts:
                names = {alert.rule_name, codes.get(alert.rule_id, "")} - {""}
                if names & set(record.data.rules):
                    count += self.add(
                        record.name, alert.entities.get(record.data.take, []), at=alert.last_seen,
                        origin=f"alert:{alert.id}", note=alert.title[:200],
                    )  # fmt: skip
        return count
