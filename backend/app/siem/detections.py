"""Detection rules: what they look like, the built-in set, and where they are stored."""

import json
import threading
import time
from datetime import UTC, datetime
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
from app.siem.query import QueryError, parse_query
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
    if value not in GROUPABLE:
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
        if self.metric == "sum" and (
            self.field not in FIELDS or FIELDS[self.field].type != "number"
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


Logic = Annotated[Threshold | Sequence | FirstSeen, Field(discriminator="type")]


class RuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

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


class Rule(RuleInput):
    id: UUID
    is_builtin: bool = False
    updated_by: str = "system"
    updated_at: datetime | None = None
    last_run: datetime | None = None
    last_error: str = ""
    last_duration_ms: int = 0
    alerts_7d: int = 0


def _rule(name: str, severity: Severity, mitre: list[str], description: str, response: str,
          logic: dict[str, Any], suppress: int = 60, enabled: bool = True) -> Rule:  # fmt: skip
    return Rule.model_validate({
        "id": uuid5(_BUILTIN_NAMESPACE, name), "name": name, "severity": severity, "mitre": mitre,
        "description": description, "response": response, "logic": logic, "is_builtin": True,
        "suppress_minutes": suppress, "is_enabled": enabled,
    })  # fmt: skip


def _threshold(query: str, by: list[str], count: int, minutes: int, **extra: Any) -> dict[str, Any]:
    return {"type": "threshold", "query": query, "group_by": by, "threshold": count,
            "window_minutes": minutes, **extra}  # fmt: skip


BUILTIN_RULES: tuple[Rule, ...] = (
    _rule(
        "Brute force from one address", "medium", ["T1110.001"],
        "Ten or more failed logons from one source address within five minutes.",
        "Check whether a logon succeeded afterwards. Block the address if it is external.",
        _threshold("action:logon outcome:failure", ["src_ip"], 10, 5),
    ),
    _rule(
        "Password spray", "high", ["T1110.003"],
        "Failed logons for eight or more different users from one address within ten minutes.",
        "List the users that were tried and look for a successful logon from the same address.",
        _threshold("action:logon outcome:failure", ["src_ip"], 8, 10, metric="distinct",
                   field="user"),
    ),
    _rule(
        "Successful logon after brute force", "critical", ["T1110", "T1078"],
        "Five failed logons and then a successful one from the same address within 30 minutes.",
        "Treat the account as compromised: end its sessions, reset the password, and review what "
        "it did after the logon.",
        {"type": "sequence", "window_minutes": 30, "steps": [
            {"query": "action:logon outcome:failure", "by": "src_ip", "count": 5},
            {"query": "action:logon outcome:success", "by": "src_ip"},
        ]},
    ),
    _rule(
        "New account added to a group", "high", ["T1136", "T1098"],
        "An account was created and then added to a group within one hour.",
        "Confirm the change with the person who made it. Disable the account if nobody did.",
        {"type": "sequence", "window_minutes": 60, "steps": [
            {"query": "action:account_created", "by": "target_user"},
            {"query": "action:group_member_added severity>=medium", "by": "target_user"},
        ]},
    ),
    _rule(
        "Privileged command soon after remote logon failures", "high", ["T1078", "T1548"],
        "Three failed logons for a user, a successful one, and then use of higher privileges.",
        "Ask the user whether this was them. If not, isolate the host and reset the password.",
        {"type": "sequence", "window_minutes": 30, "steps": [
            {"query": "action:logon outcome:failure", "by": "user", "count": 3},
            {"query": "action:logon outcome:success", "by": "user"},
            {"query": "action:privilege_use outcome:success source_type:linux", "by": "user"},
        ]},
    ),
    _rule(
        "Traffic to or from a known-bad address", "high", ["T1071"],
        "An event matched an indicator from threat intelligence, and nothing blocked it.",
        "Isolate the internal host, then find the process that made the connection.",
        _threshold("threat_indicator:* -outcome:failure", ["threat_indicator", "src_ip"], 1, 5),
        suppress=240,
    ),
    _rule(
        "Port scan", "medium", ["T1046"],
        "One address was denied on 25 or more different ports within five minutes.",
        "For an internal address, find out what runs on that computer.",
        _threshold("action:connection_denied", ["src_ip"], 25, 5, metric="distinct",
                   field="dst_port"),
        suppress=240,
    ),
    _rule(
        "Large upload to the internet", "medium", ["T1048", "T1567"],
        "One internal address sent more than 1 GB to one external address within an hour.",
        "Check the destination and the user. Backups to the cloud are a common harmless cause.",
        _threshold("direction:outbound bytes_out>0", ["src_ip", "dst_ip"], 10**9, 60, metric="sum",
                   field="bytes_out"),
        suppress=720,
    ),
    _rule(
        "Log deleted or logging turned off", "critical", ["T1070.001", "T1562.008"],
        "An event log was cleared, or audit logging was stopped.",
        "Find out who did it. Use the copies in this platform for the time before.",
        _threshold("action:log_cleared,logging_disabled outcome:success", ["host", "user"], 1, 5),
    ),
    _rule(
        "Suspicious PowerShell command line", "high", ["T1059.001", "T1027"],
        "PowerShell started with an encoded command, a hidden window or a download.",
        "Decode the command and check the parent process.",
        _threshold(
            "action:process_start process:powershell.exe,pwsh.exe "
            "command_line:*-enc*,*downloadstring*,"
            '*frombase64string*,"*-w hidden*","*-windowstyle hidden*"', ["host", "user"], 1, 5,
        ),
    ),
    _rule(
        "New Windows service", "low", ["T1543.003"],
        "A service was installed. Common during maintenance, and a common way to stay on a host.",
        "Compare the service path with the software that is approved for this host.",
        _threshold("action:service_installed", ["host"], 1, 5), suppress=240,
    ),
    _rule(
        "Cloud root account used", "high", ["T1078.004"],
        "Somebody signed in with the root user of an AWS account.",
        "Confirm it with the account owner. Daily work should never need the root user.",
        _threshold("source_type:aws_cloudtrail action:logon user:root outcome:success",
                   ["host"], 1, 5),
    ),
    _rule(
        "Web attack patterns", "medium", ["T1190"],
        "Five or more requests with SQL injection, path traversal or scanner signs.",
        "Check the status codes: a 200 after such a request needs a closer look.",
        _threshold(
            "category:web url:*union*select*,*../..*,*%2e%2e%2f*,*/etc/passwd*,"
            "*<script*,*%3cscript*,"
            "*wp-login.php*,*/.env*,*cmd.exe*", ["src_ip"], 5, 10,
        ),
        suppress=240,
    ),
    _rule(
        "Threat reported by a security product", "high", ["T1204"],
        "A firewall, IDS or endpoint product reported a threat of high severity.",
        "Check in the product whether the threat was removed or only reported.",
        _threshold("action:threat_detected severity>=high", ["rule_name", "host"], 1, 5),
        suppress=240,
    ),
    _rule(
        "Sign-in from a new country", "medium", ["T1078"],
        "A user signed in from a country that the user has not used in the last 14 days.",
        "Ask the user. Travel and VPN services are common harmless causes.",
        {"type": "first_seen", "query": "action:logon outcome:success src_country:*",
         "field": "src_country", "group_by": "user", "history_days": 14},
        suppress=1440,
    ),
    _rule(
        "Many account lockouts", "medium", ["T1110"],
        "Five or more accounts were locked within ten minutes.",
        "Look for one address or computer behind the failed logons.",
        _threshold("action:account_locked", [], 5, 10, metric="distinct", field="target_user"),
    ),
)  # fmt: skip

_COLUMNS = ["id", "name", "description", "severity", "is_enabled", "is_builtin", "is_deleted",
            "definition", "updated_by", "updated_at", "version"]  # fmt: skip


class RuleService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.app}.detection_rules"
        self._lock = threading.Lock()

    def ensure_builtin(self) -> int:
        """Add missing built-in rules. Rules that exist, or that were deleted, stay as they are."""
        known = {
            row[0]
            for row in self.db.query(f"SELECT DISTINCT id FROM {self.table}", account="rw").rows
        }
        missing = [r for r in BUILTIN_RULES if r.id not in known]
        now = datetime.now(UTC)
        if missing:
            rows = [self._row(r.model_copy(update={"updated_at": now})) for r in missing]
            self.db.insert(self.table, rows, _COLUMNS)
        return len(missing)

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
            self.db.insert(self.table, [self._row(rule)], _COLUMNS)
        return rule

    def update(self, rule_id: UUID, data: RuleInput, actor: str) -> Rule:
        with self._lock:
            current = self.get(rule_id)
            self._unique(data.name, rule_id)
            rule = Rule(id=rule_id, is_builtin=current.is_builtin, updated_by=actor,
                        updated_at=datetime.now(UTC), **data.model_dump())  # fmt: skip
            self.db.insert(self.table, [self._row(rule)], _COLUMNS)
        return rule

    def delete(self, rule_id: UUID, actor: str) -> str:
        rule = self.get(rule_id)
        changed = rule.model_copy(update={"updated_by": actor, "updated_at": datetime.now(UTC)})
        self.db.insert(self.table, [self._row(changed, deleted=True)], _COLUMNS)
        return rule.name

    def _unique(self, name: str, rule_id: UUID | None) -> None:
        if any(r.name.lower() == name.lower() and r.id != rule_id for r in self.all()):
            raise ConflictError("A rule with this name already exists.")

    @staticmethod
    def _row(r: Rule, *, deleted: bool = False) -> list[Any]:
        definition = {
            "logic": r.logic.model_dump(), "mitre": r.mitre, "response": r.response,
            "suppress_minutes": r.suppress_minutes,
        }  # fmt: skip
        return [r.id, r.name, r.description, r.severity, r.is_enabled, r.is_builtin, deleted,
                json.dumps(definition), r.updated_by, r.updated_at, time.time_ns()]  # fmt: skip
