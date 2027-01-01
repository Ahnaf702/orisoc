"""Settings that people maintain: playbooks, notebooks, dashboards, rosters, recipients and more.

Each kind has a schema of its own, and all share what matters for an audit: every change keeps the
version before it, two people cannot overwrite each other without noticing, and an old version can
be put back.
"""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from psycopg.types.json import Json
from pydantic import BaseModel, StringConstraints, ValidationError

from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres

RecordName = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$"
    ),
]
_COLUMNS = "id, name, status, version, data, created_by, created_at, updated_by, updated_at"


class Record[T: BaseModel](BaseModel):
    id: UUID
    name: str
    status: str
    version: int
    data: T
    created_by: str
    created_at: datetime
    updated_by: str
    updated_at: datetime


class Change(BaseModel):
    version: int
    status: str
    change: str
    actor: str
    ts: datetime
    data: dict[str, Any]


class Store[T: BaseModel]:
    def __init__(self, pg: Postgres, kind: str, model: type[T], what: str) -> None:
        self.pg, self.kind, self.model, self.what = pg, kind, model, what

    def _read(self, row: dict[str, Any] | None) -> Record[T]:
        if row is None:
            raise NotFoundError(f"This {self.what} does not exist.")
        return Record[self.model](**{**row, "data": self.model(**row["data"])})  # type: ignore[name-defined]

    def all(self, status: str = "") -> list[Record[T]]:
        rows = self.pg.all(
            f"SELECT {_COLUMNS} FROM config_records WHERE kind = %(kind)s AND "
            "((%(status)s = '' AND status <> 'deleted') OR status = %(status)s) "
            "ORDER BY lower(name)",
            {"kind": self.kind, "status": status},
        )
        return [self._read(r) for r in rows]

    def get(self, record_id: UUID) -> Record[T]:
        return self._read(
            self.pg.one(
                f"SELECT {_COLUMNS} FROM config_records WHERE kind = %s AND id = %s "
                "AND status <> 'deleted'",
                [self.kind, record_id],
            )
        )

    def named(self, name: str) -> Record[T] | None:
        row = self.pg.one(
            f"SELECT {_COLUMNS} FROM config_records WHERE kind = %s AND lower(name) = lower(%s) "
            "AND status <> 'deleted'",
            [self.kind, name],
        )
        return self._read(row) if row else None

    def create(self, name: str, data: T, actor: str, status: str = "active") -> Record[T]:
        with self.pg.tx() as c:
            row = c.execute(
                "INSERT INTO config_records (kind, name, status, data, created_by, updated_by) "
                f"VALUES (%s, %s, %s, %s, %s, %s) RETURNING {_COLUMNS}",
                [self.kind, name, status, Json(data.model_dump(mode="json")), actor, actor],
            ).fetchone()
            self._keep(c, row, "created", actor)
        return self._read(row)

    def update(
        self, record_id: UUID, name: str, data: T, actor: str, version: int = 0,
        *, status: str = "", change: str = "updated",
    ) -> Record[T]:  # fmt: skip
        """`version` is the one that the person saw. Without it the last write wins."""
        with self.pg.tx() as c:
            old = c.execute(
                "SELECT version, status FROM config_records WHERE kind = %s AND id = %s "
                "AND status <> 'deleted' FOR UPDATE",
                [self.kind, record_id],
            ).fetchone()
            if old is None:
                raise NotFoundError(f"This {self.what} does not exist.")
            if version and old["version"] != version:
                raise ConflictError(
                    f"Somebody changed this {self.what} in the meantime. Load it again."
                )
            row = c.execute(
                "UPDATE config_records SET name = %s, data = %s, status = %s, updated_by = %s, "
                f"updated_at = now(), version = version + 1 WHERE id = %s RETURNING {_COLUMNS}",
                [name, Json(data.model_dump(mode="json")), status or old["status"], actor,
                 record_id],
            ).fetchone()  # fmt: skip
            self._keep(c, row, change, actor)
        return self._read(row)

    def set_status(self, record_id: UUID, status: str, actor: str) -> Record[T]:
        now = self.get(record_id)
        return self.update(record_id, now.name, now.data, actor, status=status, change="status")

    def delete(self, record_id: UUID, actor: str) -> str:
        """It stays in the history."""
        now = self.get(record_id)
        self.update(record_id, now.name, now.data, actor, status="deleted", change="deleted")
        return now.name

    def history(self, record_id: UUID) -> list[Change]:
        rows = self.pg.all(
            "SELECT version, status, change, actor, ts, data FROM config_history "
            "WHERE kind = %s AND record_id = %s ORDER BY version DESC LIMIT 200",
            [self.kind, record_id],
        )
        return [Change(**r) for r in rows]

    def restore(self, record_id: UUID, version: int, actor: str) -> Record[T]:
        row = self.pg.one(
            "SELECT name, data FROM config_history WHERE kind = %s AND record_id = %s "
            "AND version = %s",
            [self.kind, record_id, version],
        )
        if row is None:
            raise NotFoundError("This version does not exist.")
        try:
            data = self.model(**row["data"])
        except ValidationError as exc:
            raise BadRequestError("This version does not fit the present format.") from exc
        return self.update(record_id, row["name"], data, actor, change="restored")

    def _keep(self, c: Any, row: dict[str, Any] | None, change: str, actor: str) -> None:
        if row:
            c.execute(
                "INSERT INTO config_history (record_id, kind, name, version, status, data, "
                "change, actor) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                [row["id"], self.kind, row["name"], row["version"], row["status"],
                 Json(row["data"]), change, actor],
            )  # fmt: skip


def changes(pg: Postgres, start: datetime, end: datetime) -> list[dict[str, Any]]:
    """Every change of a period, for the evidence of change management."""
    return [dict(r) for r in pg.all(
        "SELECT ts, kind, name, version, status, change, actor FROM config_history "
        "WHERE ts >= %s AND ts < %s ORDER BY id LIMIT 50000", [start, end])]  # fmt: skip
