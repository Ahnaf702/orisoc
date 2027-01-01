"""Measures the controls, keeps every result, and says for each clause how it stands.

Five states exist beside passed and failed: partial, unknown, stale, untested and not applicable. Only
a fresh result that passed counts as a pass. An exception that somebody approved is shown next to the
state and never changes it.
"""

import json
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from app.ai.gateway import ProviderInfo, stored_providers
from app.compliance import checks
from app.compliance.checks import Scope
from app.compliance.findings import FindingService
from app.compliance.obligations import Obligation, ObligationService
from app.compliance.packs import Clause, ControlDefinition, controls
from app.compliance.seal import SealService
from app.core.clickhouse import Database
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Record, Store
from app.services.users import ROLE_PERMISSIONS, User
from app.siem.assurance import ThirdParty
from app.siem.casework import Roster
from app.siem.drift import DriftService
from app.siem.health import HealthService
from app.siem.holds import Custody
from app.siem.quality import Problem, QualityService, affected
from app.siem.response import ResponseService
from app.siem.service_levels import ServiceLevelService
from app.siem.sources import SourceService
from app.siem.usage import UsageService

State = Literal["passed", "failed", "partial", "unknown", "stale", "untested", "not_applicable"]
# From good to bad, to find the worst of several.
ORDER: list[State] = [
    "not_applicable",
    "passed",
    "partial",
    "stale",
    "untested",
    "unknown",
    "failed",
]


class ScopeInput(BaseModel):
    """A part of the systems that is measured on its own, such as the payment systems."""

    model_config = ConfigDict(extra="forbid")
    sources: list[str] = Field(min_length=1, max_length=500)
    controls: list[str] = Field(default_factory=list, max_length=100)  # empty: those about logs


class ControlSetting(BaseModel):
    """What an organization decided about one control."""

    model_config = ConfigDict(extra="forbid")
    owner: str = Field(default="", max_length=254)
    reviewer: str = Field(default="", max_length=254)
    target: float | None = Field(default=None, ge=0, le=100)
    applies: bool = True
    why: str = Field(default="", max_length=2000)
    asked_by: str = ""
    decided_by: str = ""  # that it does not apply needs a second person


class ManualResult(BaseModel):
    """What a person found for a control that no program can judge."""

    model_config = ConfigDict(extra="forbid")
    scope: str = Field(default="", max_length=120)
    state: Literal["passed", "failed", "partial"]
    summary: str = Field(min_length=20, max_length=4000)
    population: int = Field(ge=0)
    passed: int = Field(ge=0)
    start: datetime
    end: datetime
    evidence: list[dict[str, str]] = Field(min_length=1, max_length=50)  # kind, reference, sha256


class ExceptionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: str = Field(default="", max_length=120)
    reason: str = Field(min_length=10, max_length=2000)
    risk: str = Field(min_length=10, max_length=2000)
    compensating: str = Field(default="", max_length=2000)
    until: datetime


LOG_CONTROLS = ["LOG-01", "LOG-02", "LOG-03", "LOG-04", "LOG-05", "PAY-01", "PAY-02", "PRV-01"]


class Measured:
    """Everything that the checks look at."""

    def __init__(
        self, pg: Postgres, db: Database, *, sources: SourceService, quality: QualityService, health: HealthService,
        service_levels: ServiceLevelService, response: ResponseService, drift: DriftService,
        usage: UsageService, people: Callable[[], list[User]], audit: SealService | None,
        obligations: ObligationService,
    ) -> None:  # fmt: skip
        self.pg, self.db, self.sources, self.quality, self.health = pg, db, sources, quality, health
        self.service_levels, self.response, self.audit = service_levels, response, audit
        self._drift, self._usage, self._people, self.obligations = drift, usage, people, obligations
        self.custody = Custody(pg)

    def models(self) -> list[ProviderInfo]:
        return stored_providers(self.pg)

    def people(self) -> list[User]:
        return self._people()

    def own_roles(self) -> dict[str, frozenset[str]]:
        return {
            r["name"]: frozenset(r["permissions"])
            for r in self.pg.all("SELECT name, permissions FROM roles")
        }

    def rights(self, role: str) -> frozenset[str]:
        return frozenset(ROLE_PERMISSIONS.get(role) or self.own_roles().get(role, frozenset()))

    def affected(self, problem: Problem) -> list[str]:
        return affected(problem, self.health.rules.all())

    def rosters(self) -> list[Roster]:
        return [r.data for r in Store(self.pg, "roster", Roster, "roster").all("active")]

    def companies(self) -> list[Record[ThirdParty]]:
        return Store(self.pg, "third_party", ThirdParty, "company").all()

    def differences(self) -> list[dict[str, str]] | None:
        try:
            return self._drift.differences()
        except NotFoundError:
            return None

    def forecast(self) -> dict[str, Any]:
        return self._usage.forecast()

    def needed_days(self, scope: Scope) -> dict[str, int]:
        """For each source, the longest number of days that an approved obligation names for it."""
        found: dict[str, int] = {}
        asked = self.obligations.numbers("retention_days")
        for source in self.sources.all():
            days = [i["value"] for i in asked if not i["sources"] or source.name in i["sources"]]
            if days and scope.has(source.name):
                found[source.name] = max(days)
        return found

    def review_hours(self, scope: Scope) -> int:
        return min((i["value"] for i in self.obligations.numbers("review_hours")), default=24)


RETRY = timedelta(minutes=15)  # After a check that could not run, for example during a restart


class ComplianceService:
    def __init__(
        self, pg: Postgres, measured: Measured, findings: FindingService,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self.pg, self.measured, self.findings, self._clock = pg, measured, findings, clock
        self.obligations = measured.obligations
        self.settings = Store(pg, "control_setting", ControlSetting, "control")
        self.scopes = Store(pg, "control_scope", ScopeInput, "scope")

    # --- switch ------------------------------------------------------------------------------------

    @property
    def is_on(self) -> bool:
        row = self.pg.one(
            "SELECT status FROM config_records WHERE kind = 'compliance' AND name = 'measuring'"
        )
        return bool(row and row["status"] == "active")

    def turn(self, actor: str, *, on: bool) -> None:
        """Off at first: nothing is measured and no finding opens before somebody wants it."""
        store = Store(self.pg, "compliance", _Nothing, "switch")
        found, status = store.named("measuring"), "active" if on else "off"
        if found:
            store.update(found.id, "measuring", _Nothing(), actor, status=status, change="status")
        else:
            store.create("measuring", _Nothing(), actor, status=status)

    # --- measuring ---------------------------------------------------------------------------------

    def _scopes(self, control: ControlDefinition) -> list[Scope]:
        own = [Scope(r.name, r.data.sources) for r in self.scopes.all("active")
               if control.id in (r.data.controls or LOG_CONTROLS)]  # fmt: skip
        return [Scope(), *own]

    def definition(self, control_id: str) -> ControlDefinition:
        found = controls().get(control_id)
        if found is None:
            raise NotFoundError("This control does not exist.")
        return found

    def measure(
        self, control_id: str, trigger: str = "person", scope: Scope | None = None
    ) -> list[dict[str, Any]]:
        control, now = self.definition(control_id), self._clock()
        if control.nature == "manual":
            raise BadRequestError("A person has to judge this control and enter the result.")
        setting = self.setting(control_id)
        target = control.target if setting is None or setting.target is None else setting.target
        found = []
        for one in [scope] if scope else self._scopes(control):
            answer = checks.run(control.check, self.measured, one, now)
            row = self._keep(control, one.name, answer.state(target), answer.summary, {
                "population": answer.population, "passed": answer.passed, "target": target,
                "failing": answer.failing, "values": answer.values}, answer.evidence,
                now - timedelta(days=30), now, "platform", "automated", trigger, now)  # fmt: skip
            self.findings.follow(control, row)
            found.append(row)
        return found

    def _keep(self, control: ControlDefinition, scope: str, state: str, summary: str, measured: dict[str, Any],
              evidence: list[dict[str, str]], start: datetime, end: datetime, actor: str, method: str,
              trigger: str, now: datetime) -> dict[str, Any]:  # fmt: skip
        row = self.pg.one(
            "INSERT INTO control_results (control, control_sha, scope, state, summary, measured, evidence, from_ts, to_ts, "
            "measured_at, valid_until, made_by, method, trigger) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "RETURNING *", [control.id, control.sha, scope, state, summary[:4000], _json(measured), _json(evidence), start, end,
            now, now + timedelta(days=control.valid_days), actor, method, trigger])  # fmt: skip
        return dict(row or {})

    def tick(self) -> int:
        """Each automated control when its time has come. A change that matters asks for one earlier."""
        if not self.is_on:
            return 0
        last = {r["control"]: r for r in self.pg.all(
            "SELECT DISTINCT ON (control) control, measured_at AS at, summary FROM control_results "
            "WHERE method = 'automated' ORDER BY control, measured_at DESC, id DESC")}  # fmt: skip
        now, count = self._clock(), 0
        for control in controls().values():
            due = control.id not in last or now - last[control.id]["at"] >= (
                RETRY
                if last[control.id]["summary"].startswith(checks.NOT_RUN)
                else timedelta(hours=control.every_hours)
            )
            if control.check and due and self.applies(control.id):
                self.measure(control.id, "schedule")
                count += 1
        self.findings.tell_late(now)
        return count

    def enter(self, control_id: str, data: ManualResult, actor: str) -> dict[str, Any]:
        """Counts after somebody else looked at it."""
        control, now = self.definition(control_id), self._clock()
        if data.end > now or data.start >= data.end:
            raise BadRequestError("The period has to be over, and to begin before it ends.")
        if data.passed > data.population:
            raise BadRequestError("More items passed than there are.")
        if data.scope and not self.scopes.named(data.scope):
            raise BadRequestError("There is no such scope.")
        for item in data.evidence:
            if not item.get("kind") or not item.get("reference"):
                raise BadRequestError("Each piece of evidence needs a kind and a reference.")
        measured = {
            "population": data.population,
            "passed": data.passed,
            "target": control.target,
            "failing": [],
            "values": {},
        }
        # The evidence is as old as the period that it is about, not as the day on which somebody typed it.
        row = self._keep(control, data.scope, data.state, data.summary, measured, data.evidence, data.start, data.end,
                         actor, "manual", "person", now)  # fmt: skip
        self.pg.run("UPDATE control_results SET valid_until = %s WHERE id = %s",
                    [data.end + timedelta(days=control.valid_days), row["id"]])  # fmt: skip
        return self.result(row["id"])

    def review(self, result_id: UUID, actor: str, *, is_same: bool) -> dict[str, Any]:
        row = self.result(result_id)
        if row["method"] != "manual" or row["reviewed_at"]:
            raise ConflictError("There is nothing to review.")
        if is_same or row["made_by"] == actor:
            raise ForbiddenError("Somebody else has to look at your result.")
        self.pg.run(
            "UPDATE control_results SET reviewed_by = %s, reviewed_at = now() WHERE id = %s",
            [actor, result_id],
        )
        row = self.result(result_id)
        self.findings.follow(self.definition(row["control"]), row)
        return row

    def result(self, result_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM control_results WHERE id = %s", [result_id])
        if row is None:
            raise NotFoundError("This result does not exist.")
        return _plain(row)

    def results(self, control_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return [_plain(r) for r in self.pg.all("SELECT * FROM control_results WHERE control = %s ORDER BY measured_at DESC LIMIT %s",
                                               [control_id, limit])]  # fmt: skip

    # --- settings of a control -----------------------------------------------------------------------

    def setting(self, control_id: str) -> ControlSetting | None:
        found = self.settings.named(control_id)
        return found.data if found else None

    def applies(self, control_id: str) -> bool:
        found = self.setting(control_id)
        return found is None or found.applies or not found.decided_by

    def save_setting(
        self, control_id: str, data: ControlSetting, actor: str
    ) -> Record[ControlSetting]:
        self.definition(control_id)
        if not data.applies and len(data.why.strip()) < 10:
            raise BadRequestError("Say why this control does not apply.")
        clean = data.model_copy(update={"asked_by": actor, "decided_by": ""})
        found = self.settings.named(control_id)
        status = "active" if data.applies else "waiting"
        if found:
            return self.settings.update(found.id, control_id, clean, actor, status=status)
        return self.settings.create(control_id, clean, actor, status=status)

    def decide_setting(
        self, control_id: str, actor: str, *, approve: bool, is_same: bool
    ) -> Record[ControlSetting]:
        found = self.settings.named(control_id)
        if found is None or found.status != "waiting":
            raise ConflictError("Nothing waits for a decision.")
        if is_same or found.data.asked_by == actor:
            raise ForbiddenError("Somebody else has to decide.")
        data = found.data.model_copy(update={"decided_by": actor, "applies": not approve})
        return self.settings.update(found.id, control_id, data, actor, status="active",
                                    change="approved" if approve else "rejected")  # fmt: skip

    # --- exceptions -----------------------------------------------------------------------------------

    def ask_exception(self, control_id: str, data: ExceptionInput, actor: str) -> dict[str, Any]:
        self.definition(control_id)
        now = self._clock()
        if not now < data.until <= now + timedelta(days=366):
            raise BadRequestError("An exception ends within a year.")
        row = self.pg.one("INSERT INTO control_exceptions (control, scope, reason, risk, compensating, until, asked_by) VALUES "
                          "(%s, %s, %s, %s, %s, %s, %s) RETURNING *", [control_id, data.scope, data.reason, data.risk,
                          data.compensating, data.until, actor])  # fmt: skip
        return _plain(row)

    def decide_exception(
        self, exception_id: UUID, actor: str, *, approve: bool, is_same: bool
    ) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM control_exceptions WHERE id = %s", [exception_id])
        if row is None:
            raise NotFoundError("This exception does not exist.")
        if row["status"] != "waiting":
            raise ConflictError("This was decided already.")
        if is_same or row["asked_by"] == actor:
            raise ForbiddenError("Somebody else has to accept this risk.")
        return _plain(self.pg.one("UPDATE control_exceptions SET status = %s, decided_by = %s, decided_at = now() WHERE id = %s "
                                  "RETURNING *", ["approved" if approve else "rejected", actor, exception_id]))  # fmt: skip

    def end_exception(self, exception_id: UUID) -> dict[str, Any]:
        row = self.pg.one("UPDATE control_exceptions SET status = 'ended', ended_at = now() WHERE id = %s AND status = "
                          "'approved' RETURNING *", [exception_id])  # fmt: skip
        if row is None:
            raise ConflictError("Only an approved exception can end.")
        return _plain(row)

    def exceptions(self) -> list[dict[str, Any]]:
        return [_plain(r) for r in self.pg.all("SELECT *, status = 'approved' AND until < %s AS is_over FROM control_exceptions "
                                               "ORDER BY asked_at DESC LIMIT 1000", [self._clock()])]  # fmt: skip

    # --- states ------------------------------------------------------------------------------------

    def _latest(self, at: datetime) -> dict[tuple[str, str], dict[str, Any]]:
        rows = self.pg.all(
            "SELECT DISTINCT ON (control, scope) * FROM control_results WHERE measured_at <= %(at)s AND (method = 'automated' "
            "OR (reviewed_at IS NOT NULL AND reviewed_at <= %(at)s)) ORDER BY control, scope, measured_at DESC", {"at": at})  # fmt: skip
        return {(r["control"], r["scope"]): _plain(r) for r in rows}

    def state_of(
        self,
        control_id: str,
        scope: str,
        latest: dict[tuple[str, str], dict[str, Any]],
        at: datetime,
    ) -> State:
        if not self.applies(control_id):
            return "not_applicable"
        row = latest.get((control_id, scope)) or latest.get((control_id, ""))
        if row is None:
            return "untested"
        if row["valid_until"] < at:
            return "stale"
        state: State = row["state"]
        return state

    def overview(self, at: datetime | None = None) -> dict[str, Any]:
        """Every control with its state. What is unknown, stale or untested counts as not passed."""
        now = at or self._clock()
        latest = self._latest(now)
        accepted = {(r["control"], r["scope"]): r for r in self.exceptions()
                    if r["status"] == "approved" and r["decided_at"] <= now <= r["until"]}  # fmt: skip
        open_ = self.findings.open_by_control()
        waiting = {r.name for r in self.settings.all("waiting")}
        rows = []
        for control in controls().values():
            setting = self.setting(control.id)
            for scope in [s.name for s in self._scopes(control)]:
                found = latest.get((control.id, scope))
                rows.append({
                    "control": control, "scope": scope, "state": self.state_of(control.id, scope, latest, now),
                    "owner": (setting.owner if setting else "") or control.owner,
                    "reviewer": (setting.reviewer if setting else "") or control.reviewer,
                    "result": found, "exception": accepted.get((control.id, scope)),
                    "findings": open_.get((control.id, scope), 0), "waits": control.id in waiting,
                    "sha_changed": bool(found and found["control_sha"] != control.sha),
                })  # fmt: skip
        return {"at": now, "is_on": self.is_on, "controls": rows, "score": score(rows),
                "pending_applicability": sorted(waiting)}  # fmt: skip

    # --- clauses -----------------------------------------------------------------------------------

    def assess(self, at: datetime | None = None) -> list[dict[str, Any]]:
        """Each clause of the obligations that were in force at that time."""
        now = at or self._clock()
        latest = self._latest(now)
        found = []
        for record in self.obligations.valid(now):
            item = record.data
            clauses = [
                self._clause(item, c, latest, now) for c in item.all_clauses() if item.is_asked(c)
            ]
            excluded = [{"clause": c.id, "title": c.title, "why": item.clauses[c.id].why} for c in item.all_clauses()
                        if c.id in item.clauses and not item.clauses[c.id].applies]  # fmt: skip
            found.append({"id": record.id, "version": record.version, "name": item.content.name, "edition": item.content.edition,
                          "authority": item.content.authority, "sources": item.sources, "clauses": clauses,
                          "excluded": excluded, "score": score(clauses)})  # fmt: skip
        return found

    def _clause(
        self,
        item: Obligation,
        clause: Clause,
        latest: dict[tuple[str, str], dict[str, Any]],
        now: datetime,
    ) -> dict[str, Any]:
        scope = next(
            (r.name for r in self.scopes.all("active") if set(r.data.sources) == set(item.sources)),
            "",
        )
        parts, asked = [], item.conditions(clause).given()
        for name in clause.controls:
            row = latest.get((name, scope)) or latest.get((name, ""))
            state, why = (
                self.state_of(name, scope, latest, now),
                row["summary"] if row else "Nobody measured this control yet.",
            )
            if row and asked and state in ("passed", "failed", "partial"):
                state, why = judge(asked, row, state, item.sources, now) or (state, why)
            parts.append({"control": name, "state": state, "why": why, "result": row["id"] if row else None,
                          "measured_at": row["measured_at"] if row else None})  # fmt: skip
        states: list[State] = [p["state"] for p in parts]  # type: ignore[misc]
        worst: State = max(states, key=ORDER.index) if states else "untested"
        return {"clause": clause.id, "title": clause.title, "force": clause.force, "conditions": asked, "state": worst,
                "parts": parts, "critical": any(controls()[c].critical for c in clause.controls if c in controls())}  # fmt: skip


def judge(
    asked: dict[str, int], row: dict[str, Any], state: State, sources: list[str], now: datetime
) -> tuple[State, str] | None:
    """The numbers of this clause decide, where the measurement has them. So a control that fails for the
    strictest obligation can be enough for another one."""
    values, found = row["measured"].get("values", {}), []
    for name, limit in asked.items():
        if name == "valid_days":
            age = values.get("evidence_age_days")
            days = int(age) if age is not None else (now - row["to_ts"]).days
            found.append(
                (days <= limit, f"The evidence is {days} days old, and {limit} are allowed.")
            )
        elif name == "retention_days" and name in values:
            kept = {s: d for s, d in values[name].items() if not sources or s in sources}
            if not kept:
                return "unknown", "None of these systems was measured."
            bad = sorted(s for s, d in kept.items() if d < limit)
            found.append((not bad, f"{len(bad)} of {len(kept)} sources are kept for less than {limit} days"
                          + (f": {', '.join(bad[:5])}." if bad else ".")))  # fmt: skip
        elif name in values:
            value = float(values[name])
            unit = "hours" if name.endswith("hours") else "days"
            found.append(
                (value <= limit, f"{value:,.0f} {unit} were measured, and {limit} are allowed.")
            )
    if not found:
        return None
    text = " ".join(t for _, t in found)
    if not all(good for good, _ in found):
        return "failed", text
    # Only the number of this clause was behind the base state when the check measured that number.
    decided = any(n in values for n in asked if n != "valid_days")
    return ("passed" if decided else state), text


def score(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Verified passes of everything that applies, and how much was looked at. A failed critical control
    is named beside the number, so that a high share cannot hide it."""
    counts = Counter(r["state"] for r in rows)
    applicable = len(rows) - counts["not_applicable"]
    fresh = counts["passed"] + counts["failed"] + counts["partial"]
    critical = [r["control"].id if "control" in r else r["clause"] for r in rows if r["state"] == "failed" and
                (r["control"].critical if "control" in r else r.get("critical"))]  # fmt: skip
    return {
        "applicable": applicable, "passed": counts["passed"], "states": dict(counts),
        "passed_percent": round(100 * counts["passed"] / applicable, 1) if applicable else None,
        "assessed_percent": round(100 * fresh / applicable, 1) if applicable else None,
        "failed_critical": sorted(set(critical)),
    }  # fmt: skip


class _Nothing(BaseModel):
    """Its state is all that matters."""


def _json(value: Any) -> Jsonb:
    return Jsonb(json.loads(json.dumps(value, default=str)))


def _plain(row: dict[str, Any] | None) -> dict[str, Any]:
    return {k: v for k, v in (row or {}).items() if k != "tenant"}
