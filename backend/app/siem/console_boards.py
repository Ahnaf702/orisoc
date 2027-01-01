"""Boards that people build for themselves and share.

A board holds questions and never answers. Whoever opens it gets its data with the own rights: a
board of an administrator shows a viewer nothing that the viewer could not see anyway. Viewing,
changing, sharing and exporting are separate rights, and a board for everybody needs the approval
of a second person.
"""

import json
import re
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

import yaml
from psycopg.types.json import Jsonb
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.reporting.datasets import DATASETS, Period, read
from app.reporting.metrics import FOLDER, WORK, dictionary, measure
from app.services.semantic import TimeRange, buckets, choose_interval
from app.services.store import Change, Record, Store
from app.services.users import Permission
from app.siem.boards import _field, _search
from app.siem.logs import _STEPS, LogSearchService
from app.siem.query import column
from app.siem.schema import FIELDS

Kind = Literal[
    "kpi",
    "series",
    "stacked",
    "table",
    "heatmap",
    "distribution",
    "topology",
    "geo",
    "mitre",
    "cases",
    "sla",
    "sources",
    "customers",
    "text",
]
Right = Literal["view", "edit", "share", "export"]
Who = Annotated[
    str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=3, max_length=254)
]
FORMAT = "orisoc-board-1"
MAX_BYTES = 200_000
# Words that belong to a credential. A board with one is not taken in or given out.
_SECRET = re.compile(
    r"(-----BEGIN|\b(password|passwd|secret|token|api[_-]?key|authorization)\b\s*[:=]\s*\S|bearer\s+[a-z0-9._-]{12,}|\bAKIA[0-9A-Z]{16}\b)",
    re.IGNORECASE,
)


class Widget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(default_factory=lambda: uuid4().hex[:12], pattern=r"^[A-Za-z0-9_-]{1,40}$")
    type: Kind
    title: str = Field(min_length=1, max_length=120)
    x: int = Field(default=0, ge=0, le=11)
    y: int = Field(default=0, ge=0, le=500)
    w: int = Field(default=4, ge=1, le=12)
    h: int = Field(default=4, ge=1, le=20)
    metric: str = ""
    dataset: str = ""
    query: str | None = Field(
        default=None, max_length=2000
    )  # the search of this widget, added to that of the board
    field: str = Field(default="", max_length=80)
    hours: int = Field(default=0, ge=0, le=24 * 400)  # 0: the time of the board
    refresh: int = Field(default=60, ge=15, le=3600)  # seconds
    rows: int = Field(default=20, ge=1, le=200)
    warn_at: float | None = None
    text: str = Field(default="", max_length=5000)

    @field_validator("query")
    @classmethod
    def _query(cls, value: str | None) -> str | None:
        return _search(value) if value is not None else None

    @field_validator("field")
    @classmethod
    def _name(cls, value: str) -> str:
        return _field(value)

    @model_validator(mode="after")
    def _whole(self) -> "Widget":
        if self.metric and self.metric not in WORK:
            raise ValueError(f"There is no metric named {self.metric}.")
        if self.dataset and self.dataset not in DATASETS:
            raise ValueError(f"There is no dataset named {self.dataset}.")
        if self.type == "kpi" and bool(self.metric) == (self.query is not None):
            raise ValueError("A figure comes from a metric or from a search.")
        if self.type == "table" and not self.dataset:
            raise ValueError("Choose the dataset of this table.")
        if self.type == "distribution" and not self.dataset and not self.field:
            raise ValueError("A distribution needs a dataset, or a search with a field.")
        if self.type == "stacked" and not self.field:
            raise ValueError("Choose the field that the chart is split by.")
        if self.type == "text" and not self.text.strip():
            raise ValueError("Write the text.")
        if self.x + self.w > 12:
            self.x = 12 - self.w
        return self


class Share(BaseModel):
    model_config = ConfigDict(extra="forbid")
    who: Who  # an address, "role:analyst" or "everyone"
    rights: list[Right] = Field(min_length=1, max_length=4)


class Board(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=120)
    about: str = Field(default="", max_length=1000)
    hours: int = Field(default=24, ge=1, le=24 * 400)
    query: str = Field(default="", max_length=2000)  # for every widget that searches logs
    widgets: list[Widget] = Field(default_factory=list, max_length=40)
    owner: str = ""
    shares: list[Share] = Field(default_factory=list, max_length=100)
    landing_for: list[str] = Field(default_factory=list, max_length=20)  # roles that begin with it
    approved_by: str = ""

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        return _search(value)

    @model_validator(mode="after")
    def _ids(self) -> "Board":
        if len({w.id for w in self.widgets}) != len(self.widgets):
            raise ValueError("Two widgets have the same id.")
        return self


class BoardInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=120)
    about: str = Field(default="", max_length=1000)
    hours: int = Field(default=24, ge=1, le=24 * 400)
    query: str = Field(default="", max_length=2000)
    widgets: list[Widget] = Field(default_factory=list, max_length=40)
    version: int = 0

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        return _search(value)

    @model_validator(mode="after")
    def _ids(self) -> "BoardInput":
        if len({w.id for w in self.widgets}) != len(self.widgets):
            raise ValueError("Two widgets have the same id.")
        return self


class Sharing(BaseModel):
    model_config = ConfigDict(extra="forbid")
    shares: list[Share] = Field(default_factory=list, max_length=100)
    landing_for: list[str] = Field(default_factory=list, max_length=20)
    version: int = 0


class Personal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    favorites: list[UUID] = Field(default_factory=list, max_length=50)
    landing: UUID | None = None


class Question(BaseModel):
    """One widget as it stands on the screen, also before it is saved."""

    model_config = ConfigDict(extra="forbid")
    widget: Widget
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    query: str = Field(default="", max_length=2000)

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        return _search(value)


@lru_cache
def templates() -> dict[str, dict[str, Any]]:
    """Boards to begin with, laid out from left to right."""
    found: dict[str, dict[str, Any]] = {}
    for item in yaml.safe_load((FOLDER / "boards.yml").read_text()):
        x = y = line = 0
        widgets = []
        for number, raw in enumerate(item["widgets"]):
            widget = Widget(id=f"w{number}", **raw)
            if x + widget.w > 12:
                x, y, line = 0, y + line, 0
            widget.x, widget.y = x, y
            x, line = x + widget.w, max(line, widget.h)
            widgets.append(widget)
        board = Board(
            title=item["title"], about=item["about"], hours=item["hours"], widgets=widgets
        )
        found[item["id"]] = {
            "id": item["id"],
            **board.model_dump(
                include={"title", "about", "hours", "query", "widgets"}, mode="json"
            ),
        }
    return found


class ConsoleBoards:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg
        # Version 0.6 reads the kind "board" and would stumble over these.
        self.store = Store(pg, "console_board", Board, "board")

    # --- rights -------------------------------------------------------------------------------------

    @staticmethod
    def rights(board: Board, email: str, role: str) -> set[str]:
        """What one person may do with a board. Nothing of it gives a right to data."""
        if board.owner == email.lower():
            return {"view", "edit", "share", "export", "own"}
        found: set[str] = set()
        for share in board.shares:
            if share.who in (email.lower(), f"role:{role}") or (
                share.who == "everyone" and board.approved_by
            ):
                found |= set(share.rights)
        return found | {"view"} if found else found

    def _open(self, record_id: UUID, email: str, role: str, right: str) -> Record[Board]:
        record = self.store.get(record_id)
        rights = self.rights(record.data, email, role)
        if not rights:
            raise NotFoundError("This board does not exist.")  # not even that it is there
        if right not in rights:
            raise ForbiddenError({"edit": "You may look at this board and not change it. Save a copy of your own instead.",
                                  "export": "You may not take this board out. Ask its owner."}.get(right, "Only the owner of this board may do this."))  # fmt: skip
        return record

    def all(self, email: str, role: str) -> dict[str, Any]:
        mine = self.personal(email)
        boards = []
        for record in self.store.all():
            if rights := self.rights(record.data, email, role):
                boards.append({"id": record.id, "title": record.data.title, "about": record.data.about, "owner": record.data.owner, "rights": sorted(rights), "version": record.version,
                               "updated_at": record.updated_at, "is_favorite": record.id in mine.favorites, "widgets": len(record.data.widgets), "is_approved": bool(record.data.approved_by),
                               "is_shared": bool(record.data.shares), "waits": any(s.who == "everyone" for s in record.data.shares) and not record.data.approved_by,
                               "is_role_landing": role in record.data.landing_for and bool(record.data.approved_by)})  # fmt: skip
        ids = {b["id"] for b in boards}
        landing = (
            mine.landing
            if mine.landing in ids
            else next((b["id"] for b in boards if b["is_role_landing"]), None)
        )
        return {
            "boards": sorted(boards, key=lambda b: (not b["is_favorite"], b["title"].lower())),
            "landing": landing,
            "templates": list(templates().values()),
        }

    def get(self, record_id: UUID, email: str, role: str) -> dict[str, Any]:
        record = self._open(record_id, email, role, "view")
        return {
            **record.model_dump(mode="json"),
            "rights": sorted(self.rights(record.data, email, role)),
            "draft": self.draft(email, str(record_id)),
        }

    # --- changes ------------------------------------------------------------------------------------

    def create(self, data: BoardInput, actor: str) -> Record[Board]:
        board = Board(**data.model_dump(exclude={"version"}), owner=actor.lower())
        made = self.store.create(f"{actor}/{uuid4().hex}", board, actor)
        self.drop_draft(actor, "new")
        return made

    def update(
        self, record_id: UUID, data: BoardInput, actor: str, role: str, *, may_publish: bool
    ) -> Record[Board]:
        record = self._open(record_id, actor, role, "edit")
        if record.data.approved_by and not may_publish:
            raise ForbiddenError(
                "This board is approved for everybody. Somebody with the right boards:publish has to save a change of it, or save a copy."
            )
        board = record.data.model_copy(
            update=data.model_dump(exclude={"version", "widgets"}) | {"widgets": data.widgets}
        )
        made = self.store.update(
            record_id,
            record.name,
            Board(**board.model_dump()),
            actor,
            data.version or record.version,
        )
        self.drop_draft(actor, str(record_id))
        return made

    def share(
        self, record_id: UUID, data: Sharing, actor: str, role: str, known: Any
    ) -> Record[Board]:
        record = self._open(record_id, actor, role, "share")
        for share in data.shares:
            if share.who != "everyone" and not known(share.who):
                raise BadRequestError(f"There is no account or role named {share.who}.")
        everyone = any(s.who == "everyone" for s in data.shares)
        # A change of the circle asks for a new approval.
        approved = (
            record.data.approved_by
            if everyone
            and data.shares == record.data.shares
            and data.landing_for == record.data.landing_for
            else ""
        )
        board = record.data.model_copy(
            update={"shares": data.shares, "landing_for": data.landing_for, "approved_by": approved}
        )
        return self.store.update(
            record_id, record.name, board, actor, data.version or record.version, change="shared"
        )

    def approve(self, record_id: UUID, actor: str, *, is_same: bool) -> Record[Board]:
        record = self.store.get(record_id)
        if not any(s.who == "everyone" for s in record.data.shares):
            raise ConflictError("Nobody asked to show this board to everybody.")
        if is_same or actor.lower() == record.data.owner:
            raise ForbiddenError("Somebody else has to approve a board for everybody.")
        return self.store.update(
            record_id,
            record.name,
            record.data.model_copy(update={"approved_by": actor}),
            actor,
            change="approved",
        )

    def delete(self, record_id: UUID, actor: str, role: str) -> str:
        record = self._open(record_id, actor, role, "own")
        self.store.delete(record_id, actor)
        return record.data.title

    def history(self, record_id: UUID, actor: str, role: str) -> list[Change]:
        self._open(record_id, actor, role, "view")
        return self.store.history(record_id)

    def restore(
        self, record_id: UUID, version: int, actor: str, role: str, *, may_publish: bool
    ) -> Record[Board]:
        """The widgets of an earlier version. Who may see the board stays as it is now."""
        old = next((c for c in self.history(record_id, actor, role) if c.version == version), None)
        if old is None:
            raise NotFoundError("This version does not exist.")
        before = Board(**old.data)
        return self.update(
            record_id,
            BoardInput(
                **before.model_dump(include={"title", "about", "hours", "query", "widgets"})
            ),
            actor,
            role,
            may_publish=may_publish,
        )

    # --- drafts and the own start page ----------------------------------------------------------

    def _read(self, owner: str, key: str) -> Any:
        row = self.pg.one(
            "SELECT value, updated_at FROM personal WHERE owner = %s AND key = %s",
            [owner.lower(), key],
        )
        return dict(row) if row else None

    def _write(self, owner: str, key: str, value: Any) -> None:
        self.pg.run("INSERT INTO personal (owner, key, value) VALUES (%s, %s, %s) ON CONFLICT (tenant, owner, key) DO UPDATE SET value = excluded.value, updated_at = now()",
                    [owner.lower(), key, Jsonb(value)])  # fmt: skip

    def draft(self, owner: str, board: str) -> dict[str, Any] | None:
        found: dict[str, Any] | None = self._read(owner, f"board_draft:{board}")
        return found

    def save_draft(self, owner: str, board: str, data: BoardInput) -> None:
        if board != "new":
            try:
                UUID(board)
            except ValueError as exc:
                raise NotFoundError("This board does not exist.") from exc
        self._write(owner, f"board_draft:{board}", data.model_dump(mode="json"))

    def drop_draft(self, owner: str, board: str) -> None:
        self.pg.run(
            "DELETE FROM personal WHERE owner = %s AND key = %s",
            [owner.lower(), f"board_draft:{board}"],
        )

    def personal(self, owner: str) -> Personal:
        row = self._read(owner, "boards")
        return Personal(**row["value"]) if row else Personal()

    def save_personal(self, owner: str, data: Personal) -> Personal:
        self._write(owner, "boards", data.model_dump(mode="json"))
        return data

    # --- out and in -----------------------------------------------------------------------------

    def give_out(self, record_id: UUID, actor: str, role: str) -> dict[str, Any]:
        """Questions only: no answers, no names of people, nobody who may see it."""
        record = self._open(record_id, actor, role, "export")
        content = record.data.model_dump(
            include={"title", "about", "hours", "query", "widgets"}, mode="json"
        )
        if _SECRET.search(json.dumps(content)):
            raise BadRequestError(
                "This board has something that looks like a password or a key. Remove it first."
            )
        return {"format": FORMAT, "board": content}

    def take_in(self, content: dict[str, Any], actor: str) -> Record[Board]:
        """A file from elsewhere. It becomes a board of this person alone."""
        text = json.dumps(content)
        if len(text) > MAX_BYTES:
            raise BadRequestError("This file is too large for a board.")
        if content.get("format") != FORMAT or not isinstance(content.get("board"), dict):
            raise BadRequestError("This is not a board of OriSOC.")
        if _SECRET.search(text):
            raise BadRequestError(
                "This file has something that looks like a password or a key, so it is not taken."
            )
        try:
            data = BoardInput(**content["board"])
        except ValueError as exc:
            raise BadRequestError(f"This board does not fit: {str(exc)[:300]}") from exc
        for widget in data.widgets:
            widget.id = uuid4().hex[:12]
        return self.create(data, actor)


# --- data -------------------------------------------------------------------------------------------


def _both(one: str, other: str) -> str:
    """Both searches have to match. Terms that stand side by side do, and brackets keep each whole."""
    parts = [p.strip() for p in (one, other) if p.strip()]
    return " ".join(f"( {p} )" for p in parts) if len(parts) > 1 else "".join(parts)


def _series(
    logs: LogSearchService, query: str, period: TimeRange, field: str, limit: int = 6
) -> dict[str, Any]:
    """Events over time, all together or split by the most frequent values of a field."""
    interval = choose_interval(period, None)
    axis = buckets(period, interval)
    where, params = logs.where(query, period)
    place = {b: i for i, b in enumerate(axis)}
    names, inside = [""], "''"
    if field:
        names = [v for v, _ in logs.top_values(query, period, field, limit).values]
        params |= {"names": names}
        inside = f"if(toString({column(field)}) IN {{names:Array(String)}}, toString({column(field)}), 'others')"
    rows = logs.db.query(
        f"SELECT toDateTime({_STEPS[interval]}(toDateTime(e.timestamp, 'UTC')), 'UTC') AS b, {inside} AS n, count() FROM {logs.table} WHERE {where} GROUP BY b, n", params).rows  # fmt: skip
    series: dict[str, list[int]] = {}
    for moment, name, count in rows:
        at = place.get(moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment)
        if at is not None:
            series.setdefault(name or "events", [0] * len(axis))[at] = int(count)
    order = [n or "events" for n in names] + ["others"]
    return {
        "interval": interval,
        "buckets": axis,
        "series": [{"name": n, "values": series[n]} for n in order if n in series],
    }


def _heat(logs: LogSearchService, query: str, period: TimeRange) -> dict[str, Any]:
    """Events by day of the week and hour, in UTC."""
    where, params = logs.where(query, period)
    grid = [[0] * 24 for _ in range(7)]
    for day, hour, count in logs.db.query(
        f"SELECT toDayOfWeek(e.timestamp, 0, 'UTC'), toHour(e.timestamp, 'UTC'), count() FROM {logs.table} WHERE {where} GROUP BY 1, 2",
        params,
    ).rows:
        grid[day - 1][hour] = int(count)
    return {
        "rows": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
        "columns": [f"{h:02}" for h in range(24)],
        "grid": grid,
    }


NEEDS: dict[str, tuple[Permission, ...]] = {
    "series": ("logs:read",), "stacked": ("logs:read",), "heatmap": ("logs:read",), "topology": ("logs:read",), "geo": ("logs:read",), "mitre": ("detections:read",),
    "cases": ("cases:read",), "sla": ("cases:read",), "sources": ("sources:read",),
}  # fmt: skip
_TABLES = {"cases": "open_cases", "sla": "sla_steps", "sources": "source_coverage"}


def answer(
    question: Question, services: Any, permissions: frozenset[Permission], customers: Any = None
) -> dict[str, Any]:
    """The data of one widget for the person who looks at it, at the same moment for all widgets."""
    w, now = question.widget, datetime.now(UTC)
    end = question.end or now
    start = question.start or end - timedelta(hours=w.hours or 24)
    if w.hours:
        start = end - timedelta(hours=w.hours)
    if not start < end or end - start > timedelta(days=400):
        raise BadRequestError(
            "The period has to begin before it ends, and covers at most 400 days."
        )
    about: dict[str, Any] = {
        "id": w.id,
        "type": w.type,
        "start": start,
        "end": end,
        "at": now,
        "status": "ok",
        "note": "",
        "warn": False,
    }
    if w.type == "text":
        return about
    needs = NEEDS.get(w.type, ()) or (
        ("logs:read",)
        if w.query is not None or (w.type == "distribution" and not w.dataset)
        else ()
    )
    if lacking := [n for n in needs if n not in permissions]:
        return about | {
            "status": "denied",
            "note": f"You need the right {', '.join(lacking)} to see this.",
        }
    period, moment = TimeRange(start=start, end=end), Period(start, end, now)
    query = _both(question.query, w.query or "")
    if w.type == "kpi" and w.metric:
        value = measure(w.metric, services, moment, permissions, compare=True).plain()
        over = w.warn_at is not None and value["value"] is not None and value["value"] >= w.warn_at
        return about | {
            "status": value["status"],
            "note": value["note"],
            "warn": over,
            "metric": value,
            "unit": dictionary()[w.metric].unit,
            "formula": dictionary()[w.metric].formula,
        }
    if w.type == "kpi":
        found = _series(services.logs, query, period, "")
        total = sum(sum(s["values"]) for s in found["series"])
        before = _series(
            services.logs, query, TimeRange(start=start - (end - start), end=start), ""
        )
        return about | {
            "total": total,
            "before": sum(sum(s["values"]) for s in before["series"]),
            "warn": w.warn_at is not None and total >= w.warn_at,
            "search": query,
            **found,
        }
    if w.type in ("series", "stacked"):
        return about | {
            "search": query,
            "field": w.field,
            **_series(services.logs, query, period, w.field),
        }
    if w.type == "heatmap":
        return about | {"search": query, **_heat(services.logs, query, period)}
    if w.type == "geo" or (w.type == "distribution" and not w.dataset):
        field = w.field or "src_country"
        values = services.logs.top_values(query, period, field, w.rows)
        note = (
            ""
            if values.values or field not in FIELDS or not field.endswith("country")
            else "No event has a country. Load a table of networks and places, or send the country with the events."
        )
        return about | {
            "search": query,
            "field": field,
            "values": values.values,
            "total": values.total,
            "note": note,
            "status": "unknown" if note else "ok" if values.values else "nothing",
        }
    if w.type == "topology":
        links: dict[str, Any] = services.network.relations(period, "", min(w.rows * 3, 80))
        return about | links
    if w.type == "mitre":
        covered = services.health.coverage()
        return about | {"tactics": [{"id": t, "name": name, "techniques": [{k: x[k] for k in ("id", "name", "state", "rules")} for x in covered["techniques"].get(t, []) if x["mapped"]]}
                                    for t, name in covered["tactics"].items()], "states": covered["rule_states"]}  # fmt: skip
    if w.type == "customers":
        if customers is None:
            return about | {
                "status": "denied",
                "note": "Only a provider with the right tenants:manage sees its customers.",
            }
        return about | {
            "columns": ["Customer", "State", "Open alerts", "Open cases", "Sources received"],
            "rows": customers(moment),
        }
    table = read(
        DATASETS[w.dataset or _TABLES[w.type]], services, moment, permissions, limit=w.rows
    ).plain()
    return about | table | {"id": w.id, "type": w.type, "dataset": table["id"]}
