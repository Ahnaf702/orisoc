"""What an answer consists of."""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

StatementKind = Literal["fact", "hypothesis", "advice", "limit"]
EvidenceKind = Literal[
    "events",
    "alert",
    "case",
    "chain",
    "asset",
    "indicator",
    "rule",
    "source",
    "table",
    "document",
]


class EventRef(BaseModel):
    id: str
    timestamp: datetime
    source: str  # name of the log source
    type: str
    text: str
    fields: dict[str, Any] = Field(default_factory=dict)


class Evidence(BaseModel):
    """Something that anybody can open and check."""

    ref: str = ""  # e1, e2 and so on, given when it is added
    kind: EvidenceKind
    title: str
    text: str = ""
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    count: int | None = None
    events: list[EventRef] = []
    sources: list[str] = []
    query: str = ""  # a search that shows the events
    start: datetime | None = None
    end: datetime | None = None
    link: str = ""  # a page of the console
    needs: str = ""  # a right for this alone, next to those of the tool
    columns: list[str] = []
    rows: list[list[Any]] = []


class Statement(BaseModel):
    kind: StatementKind
    text: str
    refs: list[str] = []


class Step(BaseModel):
    """A tool that was used, so that nobody has to guess where an answer comes from."""

    tool: str
    title: str
    arguments: dict[str, Any] = {}
    chosen_by: Literal["rules", "model"] = "rules"
    duration_ms: int = 0
    evidence: list[str] = []
    error: str = ""


class Subject(BaseModel):
    """What "this alert", "this incident" or "these events" mean."""

    alert_id: UUID | None = None
    case_id: UUID | None = None
    chain_id: UUID | None = None
    alert_ids: list[UUID] = []
    values: dict[str, list[str]] = {}  # user, host, ip, domain, url, hash
    query: str = ""
    start: datetime | None = None
    end: datetime | None = None
    question: str = ""

    @property
    def is_empty(self) -> bool:
        return not (
            self.alert_id or self.case_id or self.chain_id or self.alert_ids or self.query
            or any(self.values.values())
        )  # fmt: skip


class Answer(BaseModel):
    status: Literal["working", "done", "failed"] = "done"
    question: str = ""
    headline: str = ""
    statements: list[Statement] = []
    evidence: list[Evidence] = []
    steps: list[Step] = []
    suggestions: list[str] = []  # questions that could come next
    written_by: Literal["rules", "model"] = "rules"
    provider: str = ""
    model: str = ""
    is_local: bool = True
    note: str = ""
    duration_ms: int = 0
    subject: Subject = Subject()


class Period(BaseModel):
    start: datetime
    end: datetime
    label: str
    is_given: bool = True

    @property
    def when(self) -> str:
        """As part of a sentence: "in the last hour", "yesterday", "on 2026-12-24"."""
        if self.label.startswith("the "):
            return f"in {self.label}"
        if self.label[:1].isdigit():
            return f"{'from' if ' to ' in self.label else 'on'} {self.label}"
        return self.label

    @classmethod
    def last(cls, hours: float, *, now: datetime | None = None, given: bool = False) -> "Period":
        end = now or datetime.now(UTC)
        label = f"the last {hours:g} hours" if hours < 72 else f"the last {hours / 24:g} days"
        if hours == 1:
            label = "the last hour"
        return cls(start=end - timedelta(hours=hours), end=end, label=label, is_given=given)
