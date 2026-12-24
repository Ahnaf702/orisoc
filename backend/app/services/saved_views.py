"""Saved dashboard views. The owner or an administrator can change one."""

import time
from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.core.clickhouse import Database
from app.core.errors import ForbiddenError, NotFoundError
from app.services.semantic import Dimension, Filters, Metric, TimeRange

Preset = Literal["last_1h", "last_24h", "last_7d", "last_30d", "last_90d", "custom"]


class BreakdownPanel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metric: Metric
    dimension: Dimension


class ViewConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preset: Preset = "last_7d"
    custom_range: TimeRange | None = None
    filters: Filters = Filters()
    trend_metric: Metric = "revenue"
    trend_group_by: Dimension | None = None
    breakdowns: list[BreakdownPanel] = Field(default_factory=list, max_length=4)

    @model_validator(mode="after")
    def _range(self) -> Self:
        if self.preset == "custom" and self.custom_range is None:
            raise ValueError("custom_range is required when preset is custom")
        return self


class SavedViewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    shared: bool = False
    config: ViewConfig


class SavedView(SavedViewInput):
    id: UUID
    owner_id: UUID
    owner_name: str
    created_at: datetime
    updated_at: datetime
    can_edit: bool = False


_COLUMNS = ["id", "owner_id", "owner_name", "name", "shared", "config", "is_deleted", "created_at",
            "updated_at", "version"]  # fmt: skip


class SavedViewService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.saved_views"

    def _select(self, where: str, params: dict[str, str]) -> list[SavedView]:
        result = self.db.query(
            f"SELECT id, owner_id, owner_name, name, shared, config, created_at, updated_at "
            f"FROM {self.table} FINAL WHERE is_deleted = false AND {where} ORDER BY name",
            params,
            account="rw",
        )
        return [
            SavedView(**{**row, "config": ViewConfig.model_validate_json(row["config"])})
            for row in result.dicts()
        ]

    def visible_to(self, user_id: UUID, is_admin: bool) -> list[SavedView]:
        views = self._select("(owner_id = {u:UUID} OR shared = true)", {"u": str(user_id)})
        for view in views:
            view.can_edit = is_admin or view.owner_id == user_id
        return views

    def _editable(self, view_id: UUID, user_id: UUID, is_admin: bool) -> SavedView:
        found = self._select("id = {id:UUID}", {"id": str(view_id)})
        # A private view of someone else looks the same as a missing one.
        if not found or not (found[0].shared or is_admin or found[0].owner_id == user_id):
            raise NotFoundError("This saved view does not exist.")
        if not is_admin and found[0].owner_id != user_id:
            raise ForbiddenError("Only the owner can change this view.")
        return found[0]

    def create(self, data: SavedViewInput, user_id: UUID, user_name: str) -> SavedView:
        now = datetime.now(UTC)
        view = SavedView(
            id=uuid4(), owner_id=user_id, owner_name=user_name, created_at=now, updated_at=now,
            can_edit=True, **data.model_dump(),
        )  # fmt: skip
        self._write(view)
        return view

    def update(
        self, view_id: UUID, data: SavedViewInput, user_id: UUID, is_admin: bool
    ) -> SavedView:
        current = self._editable(view_id, user_id, is_admin)
        view = SavedView(
            **{**current.model_dump(), **data.model_dump(), "updated_at": datetime.now(UTC),
               "can_edit": True}
        )  # fmt: skip
        self._write(view)
        return view

    def delete(self, view_id: UUID, user_id: UUID, is_admin: bool) -> None:
        self._write(self._editable(view_id, user_id, is_admin), deleted=True)

    def _write(self, v: SavedView, *, deleted: bool = False) -> None:
        row = [v.id, v.owner_id, v.owner_name, v.name, v.shared, v.config.model_dump_json(),
               deleted, v.created_at, v.updated_at, time.time_ns()]  # fmt: skip
        self.db.insert(self.table, [row], _COLUMNS)
