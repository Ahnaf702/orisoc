"""What the rules can really see now, and how long an event takes until somebody hears of it."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.postgres import Postgres
from app.siem.detections import Rule, RuleService, Sequence, builtin_rules, required_fields
from app.siem.engine import KIND_FIELDS
from app.siem.matcher import compile_terms
from app.siem.quality import FIELDS, Problem, QualityService, affected
from app.siem.rulebook import tactics, techniques

State = Literal["live", "degraded", "no_data", "failing", "off", "none"]
RANK: dict[State, int] = {"live": 5, "degraded": 4, "failing": 3, "no_data": 2, "off": 1, "none": 0}
FED_HOURS = 24
FILLED = 0.05  # a field that almost no event fills is not there


class RuleHealth(BaseModel):
    rule_id: Any
    code: str
    name: str
    mitre: list[str]
    state: State
    is_enabled: bool
    is_fed: bool = False  # events arrived that can match
    is_evaluated: bool = False
    is_tested: bool = False  # the examples of the library belong to exactly this logic
    source_types: list[str] = []  # that can feed it now
    needs: list[str] = []
    last_run: datetime | None = None
    alerts_7d: int = 0
    gap: str = ""  # why it is not live, in words


class HealthService:
    def __init__(
        self, pg: Postgres, db: Database, settings: IntelSettings, quality: QualityService
    ) -> None:
        self.pg, self.db, self.settings, self.quality = pg, db, settings, quality
        self.rules = RuleService(db)

    # --- coverage ----------------------------------------------------------------------------

    def rule_states(self, now: datetime | None = None) -> list[RuleHealth]:
        now = now or datetime.now(UTC)
        kinds = [
            dict(zip(KIND_FIELDS, row, strict=True))
            for row in self.db.query(
                f"SELECT DISTINCT {', '.join(KIND_FIELDS)} "
                f"FROM {self.db.analytics}.security_hourly WHERE hour >= {{s:DateTime('UTC')}}",
                {"s": now - timedelta(hours=FED_HOURS)},
            ).rows
        ]
        shares = self.quality.shares()
        problems = self.quality.open()
        library = {r.id: r.logic for r in builtin_rules()}
        return [
            self._state(rule, kinds, shares, problems, now, library.get(rule.id) == rule.logic)
            for rule in self.rules.all()
        ]

    def _state(
        self, rule: Rule, kinds: list[dict[str, Any]], shares: dict[str, dict[str, float]],
        problems: list[Problem], now: datetime, is_tested: bool,
    ) -> RuleHealth:  # fmt: skip
        logic = rule.logic
        queries = [s.query for s in logic.steps] if isinstance(logic, Sequence) else [logic.query]
        types: set[str] = set()
        missing = ""
        for query in queries:
            test = compile_terms(query, KIND_FIELDS)
            found = {k["source_type"] for k in kinds if test(k)}
            if rule.sources:
                found &= set(rule.sources)
            if not found and not missing:
                missing = query
            types |= found
        needs = [f for f in required_fields(logic) if f in FIELDS and f not in KIND_FIELDS]
        known = [shares[t] for t in types if t in shares]
        # Without a count yet, nothing is said about fields.
        empty = [f for f in needs if known and all(s.get(f, 0) < FILLED for s in known)]
        broken = [p for p in problems if rule.is_enabled and p.kind in ("field", "unparsed")
                  and p.source_type in types and affected(p, [rule])]  # fmt: skip
        late = timedelta(seconds=self.settings.detection_interval_seconds * 3 + 60)
        is_evaluated = bool(rule.last_run and not rule.last_error and now - rule.last_run < late)
        state: State
        if not rule.is_enabled:
            state, gap = "off", "The rule is turned off."
        elif not is_evaluated:
            state = "failing"
            gap = rule.last_error or (
                f"It has not run since {rule.last_run:%Y-%m-%d %H:%M} UTC." if rule.last_run
                else "It has not run yet."
            )  # fmt: skip
        elif missing:
            state = "no_data"
            gap = f"No event of the last {FED_HOURS} hours can match {missing}."
        elif empty:
            state, gap = "degraded", f"No source fills {', '.join(empty)}."
        elif broken:
            state, gap = "degraded", " ".join(f"{p.source_name}: {p.text}" for p in broken[:3])
        else:
            state, gap = "live", ""
        return RuleHealth(
            rule_id=rule.id, code=rule.code, name=rule.name, mitre=rule.mitre, state=state,
            is_enabled=rule.is_enabled, is_fed=not missing, is_evaluated=is_evaluated,
            is_tested=is_tested, source_types=sorted(types), needs=required_fields(logic),
            last_run=rule.last_run, alerts_7d=rule.alerts_7d, gap=gap,
        )  # fmt: skip

    def coverage(self) -> dict[str, Any]:
        """Per technique, the best state that a rule gives it, and how many rules are in each."""
        by_technique: dict[str, list[RuleHealth]] = defaultdict(list)
        for health in (states := self.rule_states()):
            for technique in health.mitre:
                by_technique[technique].append(health)
        result: dict[str, list[dict[str, Any]]] = {tactic: [] for tactic in tactics()}
        for item in techniques().values():
            rules = by_technique.get(item.id, [])
            best = max((r.state for r in rules), key=RANK.__getitem__, default="none")
            counts: dict[str, int] = defaultdict(int)
            for r in rules:
                counts[r.state] += 1
            for tactic in item.tactics:
                result[tactic].append({
                    "id": item.id, "name": item.name, "rules": sum(r.is_enabled for r in rules),
                    "mapped": len(rules), "state": best, "states": counts,
                    "tested": sum(r.is_tested for r in rules),
                    "gap": "" if best == "live" else next((r.gap for r in rules
                                                           if r.state == best), "No rule."),
                })  # fmt: skip
        totals: dict[str, int] = defaultdict(int)
        for health in states:
            totals[health.state] += 1
        return {"tactics": tactics(), "techniques": result, "rule_states": totals}

    # --- latency -----------------------------------------------------------------------------

    def latency(self, hours: int = 24) -> dict[str, Any]:
        """The delay of each stage. A stage that nothing went through has no figures."""
        start = datetime.now(UTC) - timedelta(hours=hours)
        a, p = self.db.analytics, {"s": start}
        late = "quantiles(0.5, 0.95, 0.99)"
        arrival = self.db.query(
            # An event from the future means that a clock is wrong, and not that it was fast.
            "SELECT countIf(d >= 0), quantilesIf(0.5, 0.95, 0.99)(d, d >= 0), "
            "countIf(d < -1000) FROM (SELECT dateDiff('millisecond', e.timestamp, e.received_at) "
            f"AS d FROM {a}.security_events AS e WHERE e.received_at >= {{s:DateTime64(3, 'UTC')}} "
            "AND e.timestamp >= {s:DateTime64(3, 'UTC')} AND e.source_type != 'orisoc_check')", p,
        ).rows[0]  # fmt: skip
        stored = self.db.query(
            f"SELECT count(), {late}(greatest(0, dateDiff('millisecond', e.received_at, "
            f"toDateTime64(e.inserted_at, 3, 'UTC')))) FROM {a}.security_events AS e "
            "WHERE e.received_at >= {s:DateTime64(3, 'UTC')}", p,
        ).rows[0]  # fmt: skip
        raised = self.db.query(
            f"SELECT JSONExtractString(data, 'evaluation') AS way, count(), "
            f"{late}(greatest(0, JSONExtractInt(data, 'delay_ms'))) "
            f"FROM {self.db.app}.alert_activity WHERE kind = 'created' "
            "AND ts >= {s:DateTime64(3, 'UTC')} AND JSONHas(data, 'delay_ms') "
            "GROUP BY way ORDER BY way", p, account="rw",
        ).rows  # fmt: skip
        told = self.pg.one(
            "SELECT count(*) AS n, percentile_cont(ARRAY[0.5, 0.95, 0.99]) WITHIN GROUP (ORDER BY "
            "extract(epoch FROM accepted_at - created_at) * 1000) AS q FROM notifications "
            "WHERE topic = 'alert' AND status = 'accepted' AND created_at >= %s", [start],
        )  # fmt: skip
        stages = [
            _stage("From the event to the collector", *arrival[:2]),
            _stage("From the collector to the storage, to a second", *stored),
        ]
        for way, count, values in raised:
            name = "urgent" if way == "urgent" else "ordinary"
            stages.append(_stage(f"From the last event to the alert, {name} rules", count, values))
        stages.append(
            _stage("From the alert to the receiver", told["n"], told["q"]) if told and told["n"]
            else _stage("From the alert to the receiver", 0, [])
        )  # fmt: skip
        return {"hours": hours, "stages": stages, "from_the_future": arrival[2],
                "scheduled_seconds": self.settings.detection_interval_seconds,
                "urgent_seconds": self.settings.detection_urgent_seconds}  # fmt: skip


def _stage(name: str, count: int, values: Any) -> dict[str, Any]:
    p50, p95, p99 = (round(float(v)) for v in values) if count else (None, None, None)
    return {"name": name, "count": int(count), "p50_ms": p50, "p95_ms": p95, "p99_ms": p99}
