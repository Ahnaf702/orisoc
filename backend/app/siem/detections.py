"""Detection rules: what they look like, the built-in set, and where they are stored."""

import json
import threading
import time
from collections.abc import Iterable
from datetime import UTC, date, datetime
from typing import Annotated, Any, Literal, Self
from uuid import UUID, uuid4, uuid5

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.core.clickhouse import Database
from app.core.config import Severity
from app.core.errors import ConflictError, NotFoundError
from app.siem.query import Group, QueryError, Term, is_source_field, parse_query
from app.siem.schema import FIELDS

_BUILTIN_NAMESPACE = UUID("c1a5b0de-7f0e-4b5e-9c57-5f0d7f1f2a33")

Query = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Window = Annotated[int, Field(ge=1, le=1440)]
GROUPABLE = tuple(n for n, f in FIELDS.items() if f.groupable and f.type != "severity")


def _check_query(value: str) -> str:
    try:
        if not parse_query(value):
            raise ValueError("needs at least one term")
    except QueryError as exc:
        raise ValueError(str(exc)) from exc
    return value


def _check_field(value: str) -> str:
    if value not in GROUPABLE and not is_source_field(value):
        raise ValueError(f"{value} is not a field that can be grouped")
    return value


class Threshold(BaseModel):
    """Raise an alert when a group reaches a number of events within a time window."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["threshold"]
    query: Query
    group_by: list[str] = Field(default_factory=list, max_length=3)
    metric: Literal["count", "distinct", "sum"] = "count"
    field: str = ""
    threshold: int = Field(ge=1, le=10**15)
    window_minutes: Window = 5

    _query = field_validator("query")(_check_query)

    @model_validator(mode="after")
    def _fields(self) -> Self:
        for name in self.group_by:
            _check_field(name)
        if self.metric == "distinct":
            _check_field(self.field)
            if self.threshold > 1000:
                raise ValueError("threshold: at most 1000 different values")
        if self.metric == "sum" and not (
            is_source_field(self.field)
            or (self.field in FIELDS and FIELDS[self.field].type == "number")
        ):
            raise ValueError("field: a sum needs a number, such as bytes_out")
        return self


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: Query
    by: str
    count: int = Field(default=1, ge=1, le=100_000)

    _query = field_validator("query")(_check_query)
    _by = field_validator("by")(_check_field)


class Sequence(BaseModel):
    """Raise an alert when steps happen in this order for one value, across any sources. The
    value can sit in a different field in each step, such as target_user and then user."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["sequence"]
    steps: list[Step] = Field(min_length=2, max_length=5)
    window_minutes: Window = 30


class FirstSeen(BaseModel):
    """Raise an alert when a value appears that was not there in the days before."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["first_seen"]
    query: Query
    field: str
    group_by: str = ""
    history_days: int = Field(default=14, ge=1, le=90)

    _query = field_validator("query")(_check_query)
    _field = field_validator("field")(_check_field)

    @field_validator("group_by")
    @classmethod
    def _group(cls, value: str) -> str:
        return _check_field(value) if value else value


class Absence(BaseModel):
    """Raise an alert when something happens and what should come with it does not: an account
    that nobody uses after it was created, or a change without an approval before it. This follows
    the state of one value over time, across any sources."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["absence"]
    query: Query
    by: str
    expected: Query
    expected_by: str = ""  # empty: the same field
    direction: Literal["after", "before"] = "after"
    window_minutes: Window = 30

    _query = field_validator("query", "expected")(_check_query)
    _by = field_validator("by")(_check_field)

    @field_validator("expected_by")
    @classmethod
    def _other(cls, value: str) -> str:
        return _check_field(value) if value else value


Logic = Annotated[Threshold | Sequence | FirstSeen | Absence, Field(discriminator="type")]


def in_words(logic: Logic) -> str:
    """What a rule waits for, as a sentence."""
    if isinstance(logic, Sequence):
        steps = ", then ".join(
            f"{f'{s.count} times ' if s.count > 1 else ''}{s.query} (by {s.by})"
            for s in logic.steps
        )
        return f"These steps in this order within {logic.window_minutes} minutes: {steps}."
    if isinstance(logic, FirstSeen):
        group = f" for the same {logic.group_by}" if logic.group_by else ""
        return (
            f"A {logic.field} that did not occur in the {logic.history_days} days before{group}, "
            f"in events for {logic.query}."
        )
    if isinstance(logic, Absence):
        side = "followed" if logic.direction == "after" else "preceded"
        return (
            f"An event for {logic.query} that is not {side} within {logic.window_minutes} minutes "
            f"by {logic.expected} for the same {logic.by}."
        )
    amount = {
        "count": f"{logic.threshold:,} {'event' if logic.threshold == 1 else 'events'}",
        "distinct": f"{logic.threshold:,} different values of {logic.field}",
        "sum": f"a total {logic.field} of {logic.threshold:,}",
    }[logic.metric]
    group = f" for the same {' and '.join(logic.group_by)}" if logic.group_by else ""
    if logic.metric == "count" and logic.threshold == 1:
        return f"Any event for {logic.query}."
    return f"At least {amount} within {logic.window_minutes} minutes{group}, in {logic.query}."


def required_fields(logic: Logic) -> list[str]:
    """The fields that a source has to fill, so that a rule can work at all."""
    queries: list[str]
    names: list[str]
    if isinstance(logic, Sequence):
        queries, names = [s.query for s in logic.steps], [s.by for s in logic.steps]
    elif isinstance(logic, Absence):
        queries, names = [logic.query, logic.expected], [logic.by, logic.expected_by]
    elif isinstance(logic, FirstSeen):
        queries, names = [logic.query], [logic.field, logic.group_by]
    else:
        queries, names = [logic.query], [*logic.group_by, logic.field]
    found = [f for q in queries for f in _needed(parse_query(q))] + [n for n in names if n]
    return list(dict.fromkeys(found))


def _needed(terms: Iterable[Term | Group]) -> list[str]:
    found: list[str] = []
    for term in terms:
        if term.negate:
            continue
        if isinstance(term, Group):  # what every alternative needs
            options = [_needed(option) for option in term.options]
            found += [f for f in options[0] if all(f in o for o in options)]
        else:
            found.append(term.field or "raw")
    return found


class RuleException(BaseModel):
    """Events that a rule leaves out for a while. It always has a reason, an owner and an end."""

    model_config = ConfigDict(extra="forbid")
    query: Query
    reason: str = Field(min_length=3, max_length=500)
    owner: str = Field(min_length=3, max_length=254)
    expires: date

    _query = field_validator("query")(_check_query)


def with_exceptions(logic: Logic, exceptions: Iterable[RuleException]) -> Logic:
    """Leaves the events out of the first condition, which is what a rule counts or starts with."""
    extra = "".join(f" NOT ( {e.query} )" for e in exceptions)
    if isinstance(logic, Sequence):
        steps = [s.model_copy(update={"query": s.query + extra}) for s in logic.steps]
        return logic.model_copy(update={"steps": steps})
    return logic.model_copy(update={"query": logic.query + extra})


# Fields that version 0.4 does not know. They are stored only when somebody uses them, so that
# version can still read all other rules.
ROLLBACK = "rollback"  # the author of what app/cli/prepare_rollback.py writes
NEW_FIELDS = ("evaluation", "origin", "exceptions")


class RuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @field_validator("code", mode="before", check_fields=False)
    @classmethod
    def _new_code(cls, value: object) -> object:
        """Included rules that somebody changed in version 0.3 keep their change, but not the code
        with the old name."""
        return value.replace("VGT-", "ORI-", 1) if isinstance(value, str) else value

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=120)]
    description: str = Field(default="", max_length=1000)
    severity: Severity
    is_enabled: bool = True
    logic: Logic
    mitre: list[Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]] = Field(
        default_factory=list, max_length=10
    )
    # New events join an open alert of the same group until it has been quiet for this long.
    suppress_minutes: int = Field(default=60, ge=0, le=10_080)
    response: str = Field(default="", max_length=2000)
    # How likely it is that an alert of this rule is a real problem.
    confidence: int = Field(default=60, ge=1, le=100)
    sources: list[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,60}$")]] = Field(
        default_factory=list, max_length=20
    )
    false_positives: str = Field(default="", max_length=2000)
    investigation: str = Field(default="", max_length=2000)
    code: str = Field(default="", max_length=20)
    # Urgent rules are asked every few seconds, the others every minute.
    evaluation: Literal["scheduled", "urgent"] = "scheduled"
    # Where an imported rule comes from: format, id, revision, author, license, warnings.
    origin: dict[str, Any] = Field(default_factory=dict)
    # A field, its values, a reason, who asked for it, and the day it ends.
    exceptions: list["RuleException"] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _exceptions_fit(self) -> Self:
        if self.exceptions:
            required_fields(with_exceptions(self.logic, self.exceptions))  # reads every query
        return self

    @property
    def effective(self) -> Logic:
        """The logic with the exceptions that count today."""
        today = datetime.now(UTC).date()
        now = [e for e in self.exceptions if e.expires >= today]
        return with_exceptions(self.logic, now) if now else self.logic


class Rule(RuleInput):
    id: UUID
    is_builtin: bool = False
    updated_by: str = "system"
    updated_at: datetime | None = None
    last_run: datetime | None = None
    last_error: str = ""
    last_duration_ms: int = 0
    alerts_7d: int = 0


def builtin_rules() -> tuple[Rule, ...]:
    """The library from rules/. The id comes from the name, so it is the same everywhere."""
    from app.siem.rulebook import load

    fields = set(RuleInput.model_fields)
    return tuple(
        Rule(id=uuid5(_BUILTIN_NAMESPACE, r.name), is_builtin=True, **r.model_dump(include=fields))
        for r in load()
    )


def _history(rule: Rule) -> dict[str, Any]:
    known = set(RuleInput.model_fields)
    unused = {n for n in NEW_FIELDS if getattr(rule, n) == RuleInput.model_fields[n].get_default(
        call_default_factory=True)}  # fmt: skip
    return rule.model_dump(mode="json", include=known - unused)


class RuleVersion(BaseModel):
    version: int
    ts: datetime
    actor: str
    is_deleted: bool
    rule: RuleInput


_COLUMNS = ["id", "name", "description", "severity", "is_enabled", "is_builtin", "is_deleted",
            "definition", "updated_by", "updated_at", "version"]  # fmt: skip


class RuleService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.detection_rules"
        self._lock = threading.Lock()

    def ensure_builtin(self) -> int:
        """Add new built-in rules, and update those that nobody has changed. Rules that a person
        changed or deleted stay as they are. Those that were only taken out for a way back to an
        older version return. Returns the number of rules that were written."""
        known = {
            row[0]: row[1:]
            for row in self.db.query(
                "SELECT id, definition, updated_by, is_deleted, description, severity, is_enabled "
                f"FROM {self.table} FINAL", account="rw",
            ).rows
        }  # fmt: skip
        now, write = datetime.now(UTC), []
        for rule in builtin_rules():
            definition = json.dumps(self._definition(rule))
            if rule.id in known:
                before, author, deleted, description, severity, was_on = known[rule.id]
                same = (before, description, severity) == (
                    definition, rule.description, rule.severity,
                )  # fmt: skip
                if author == ROLLBACK and deleted:
                    rule = rule.model_copy(update={"is_enabled": was_on})
                elif author != "system" or deleted or same:
                    continue
            write.append(rule.model_copy(update={"updated_at": now}))
        if write:
            self._insert(write)
        return len(write)

    def _insert(self, rules: list[Rule], *, deleted: bool = False) -> None:
        self.db.insert(self.table, [self._row(r, deleted=deleted) for r in rules], _COLUMNS)
        self.db.insert(
            f"{self.db.app}.rule_history",
            [[r.id, r.updated_at, r.updated_by, deleted,
              json.dumps(_history(r))] for r in rules],
            ["rule_id", "ts", "actor", "is_deleted", "definition"],
        )  # fmt: skip

    def history(self, rule_id: UUID) -> list[RuleVersion]:
        """Every version of a rule, the newest first."""
        rows = self.db.query(
            f"SELECT ts, actor, is_deleted, definition FROM {self.db.app}.rule_history "
            "WHERE rule_id = {id:UUID} ORDER BY ts DESC LIMIT 100",
            {"id": str(rule_id)}, account="rw",
        ).rows  # fmt: skip
        return [
            RuleVersion(version=len(rows) - i, ts=ts, actor=actor, is_deleted=gone,
                        rule=RuleInput.model_validate_json(definition))
            for i, (ts, actor, gone, definition) in enumerate(rows)
        ]  # fmt: skip

    def all(self) -> list[Rule]:
        rows = self.db.query(
            "SELECT r.id AS id, r.name AS name, r.description AS description, "
            "r.severity AS severity, r.is_enabled AS is_enabled, r.is_builtin AS is_builtin, "
            "r.definition AS definition, r.updated_by AS updated_by, r.updated_at AS updated_at, "
            "s.last_run AS last_run, s.error AS last_error, s.duration_ms AS last_duration_ms, "
            "a.n AS alerts_7d "
            f"FROM (SELECT * FROM {self.table} FINAL WHERE is_deleted = false) AS r "
            f"LEFT JOIN (SELECT * FROM {self.db.app}.rule_state FINAL) AS s ON s.rule_id = r.id "
            f"LEFT JOIN (SELECT rule_id, count() AS n FROM {self.db.app}.alerts FINAL "
            "WHERE created_at > now() - INTERVAL 7 DAY GROUP BY rule_id) AS a ON a.rule_id = r.id "
            "ORDER BY r.name",
            account="rw",
        ).dicts()
        rules = []
        for row in rows:
            row.update(json.loads(row.pop("definition")))
            if row["last_run"] is not None and row["last_run"].year < 2000:
                row["last_run"] = None  # no state yet: the join returns 1970
            rules.append(Rule(**row))
        return rules

    def get(self, rule_id: UUID) -> Rule:
        for rule in self.all():
            if rule.id == rule_id:
                return rule
        raise NotFoundError("This detection rule does not exist.")

    def create(self, data: RuleInput, actor: str) -> Rule:
        with self._lock:
            self._unique(data.name, None)
            rule = Rule(id=uuid4(), updated_by=actor, updated_at=datetime.now(UTC),
                        **data.model_dump())  # fmt: skip
            self._insert([rule])
        return rule

    def update(self, rule_id: UUID, data: RuleInput, actor: str) -> Rule:
        with self._lock:
            current = self.get(rule_id)
            self._unique(data.name, rule_id)
            rule = Rule(id=rule_id, is_builtin=current.is_builtin, updated_by=actor,
                        updated_at=datetime.now(UTC), **data.model_dump())  # fmt: skip
            self._insert([rule])
        return rule

    def delete(self, rule_id: UUID, actor: str) -> str:
        rule = self.get(rule_id)
        changed = rule.model_copy(update={"updated_by": actor, "updated_at": datetime.now(UTC)})
        self._insert([changed], deleted=True)
        return rule.name

    def _unique(self, name: str, rule_id: UUID | None) -> None:
        if any(r.name.lower() == name.lower() and r.id != rule_id for r in self.all()):
            raise ConflictError("A rule with this name already exists.")

    @staticmethod
    def _definition(r: Rule) -> dict[str, Any]:
        """What has no column of its own."""
        names = {"logic", "mitre", "response", "suppress_minutes", "confidence", "sources",
                 "false_positives", "investigation", "code"}  # fmt: skip
        found = r.model_dump(include=names)
        more = r.model_dump(mode="json", include=set(NEW_FIELDS), exclude_defaults=True)
        return {**found, **more}

    @staticmethod
    def _row(r: Rule, *, deleted: bool = False) -> list[Any]:
        return [r.id, r.name, r.description, r.severity, r.is_enabled, r.is_builtin, deleted,
                json.dumps(RuleService._definition(r)), r.updated_by, r.updated_at,
                time.time_ns()]  # fmt: skip
