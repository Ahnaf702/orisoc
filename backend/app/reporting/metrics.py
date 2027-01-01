"""The metrics of the dictionary in `reporting/metrics.yml`, each counted in one place.

A value is nothing when the data for it is missing. What stays out of a figure is counted beside it.
"""

import math
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict

from app.core.config import REPO_ROOT
from app.reporting.datasets import _ALERTS, _OPEN, Period, _ask
from app.services.users import Permission
from app.siem.service_levels import counted_minutes

FOLDER = REPO_ROOT / "reporting"


class Metric(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    owner: str
    unit: Literal["minutes", "count", "percent", "bytes", "money"]
    clock: Literal["", "elapsed", "business", "both"] = ""
    aggregation: list[str]
    formula: str
    numerator: str = ""
    denominator: str = ""
    population: str
    exclude: str
    fields: list[str]
    milestone: str = ""


@lru_cache
def dictionary() -> dict[str, Metric]:
    found = yaml.safe_load((FOLDER / "metrics.yml").read_text())
    return {m["id"]: Metric(**m) for m in found["metrics"]}


@lru_cache
def version() -> str:
    return str(yaml.safe_load((FOLDER / "metrics.yml").read_text())["version"])


@dataclass
class Value:
    """`value` is the headline: a count, a share or the median of a time."""

    id: str = ""
    value: float | None = None
    count: int | None = None
    mean: float | None = None
    median: float | None = None
    p95: float | None = None
    numerator: float | None = None
    denominator: float | None = None
    business_median: float | None = None
    beside: dict[str, float] = field(default_factory=dict)  # what stayed out of the figure
    note: str = ""
    before: float | None = None
    status: str = "ok"

    def plain(self) -> dict[str, Any]:
        return {k: round(v, 3) if isinstance(v, float) else v for k, v in asdict(self).items()}


def unknown(why: str) -> Value:
    return Value(note=why, status="unknown")


def share(part: float, whole: float, why: str, **beside: float) -> Value:
    """With nothing to divide by there is no share: not 0 and not 100."""
    if not whole:
        return Value(note=why, status="unknown", beside=beside, numerator=part, denominator=whole)
    return Value(value=100 * part / whole, numerator=part, denominator=whole, beside=beside)


def spread(values: list[float], why: str, **beside: float) -> Value:
    if not values:
        return Value(note=why, status="unknown", count=0, beside=beside)
    values = sorted(values)
    middle = len(values) // 2
    median = values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2
    return Value(value=median, count=len(values), mean=math.fsum(values) / len(values), median=median,
                 p95=values[math.ceil(0.95 * len(values)) - 1], beside=beside)  # fmt: skip


Work = Callable[[Any, Period], Value]
WORK: dict[str, tuple[tuple[Permission, ...], Work]] = {}


def _metric(name: str, *needs: Permission) -> Callable[[Work], Work]:
    def keep(work: Work) -> Work:
        WORK[name] = (needs, work)
        return work

    return keep


def _count(engine: str, sql: str) -> Work:
    return lambda s, p: Value(value=float(_ask(engine, sql, s, p)[0][0] or 0))


def _no_rules(s: Any, p: Period) -> bool:
    return not _ask(
        "ch",
        "SELECT count() FROM {app}.detection_rules FINAL WHERE is_enabled AND NOT is_deleted",
        s,
        p,
    )[0][0]


# --- alerts ---------------------------------------------------------------------------------------


@_metric("activity_to_detection", "alerts:read")
def _detect(s: Any, p: Period) -> Value:
    rows = _ask(
        "ch",
        f"SELECT dateDiff('second', first_seen, created_at), toYear(first_seen) < 1971 FROM {_ALERTS} WHERE created_at >= :a",
        s,
        p,
    )
    good = [r[0] / 60 for r in rows if not r[1] and r[0] >= 0]
    return spread(good, "No alert with a usable time of its first event.", without_time=sum(1 for r in rows if r[1]),
                  from_the_future=sum(1 for r in rows if not r[1] and r[0] < 0))  # fmt: skip


@_metric("receipt_to_detection", "alerts:read")
def _receipt(s: Any, p: Period) -> Value:
    rows = _ask(
        "ch",
        "SELECT JSONExtractInt(data, 'delay_ms') FROM {app}.alert_activity WHERE kind = 'created' AND ts >= :a AND ts < :b AND JSONHas(data, 'delay_ms')",
        s,
        p,
    )
    return spread([max(0, r[0]) / 60_000 for r in rows], "No alert with a measured delay.")


def _alert_time(column: str, beside: str) -> Work:
    def work(s: Any, p: Period) -> Value:
        rows = _ask(
            "ch",
            f"SELECT dateDiff('second', created_at, {column}), {column} IS NULL OR toYear({column}) < 1971 FROM {_ALERTS} WHERE created_at >= :a",
            s,
            p,
        )
        done = [r[0] / 60 for r in rows if not r[1] and r[0] >= 0]
        return spread(
            done,
            "No alert of this period reached this step." if rows else "No alert was raised.",
            **{beside: sum(1 for r in rows if r[1])},
        )

    return work


_metric("alert_acknowledgment", "alerts:read")(_alert_time("acknowledged_at", "not_looked_at"))
_metric("alert_closure", "alerts:read")(_alert_time("closed_at", "still_open"))


@_metric("alerts_raised", "alerts:read")
def _raised(s: Any, p: Period) -> Value:
    if _no_rules(s, p):
        return unknown("No detection rule is on, so no alert could be raised.")
    return Value(
        value=_ask("ch", f"SELECT count() FROM {_ALERTS} WHERE created_at >= :a", s, p)[0][0]
    )


_metric("alerts_open", "alerts:read")(_count("ch", f"SELECT count() FROM {_ALERTS} WHERE {_OPEN}"))
_metric("urgent_unassigned", "alerts:read")(_count("ch", f"SELECT count() FROM {_ALERTS} WHERE {_OPEN} AND assignee = '' AND severity IN ('critical', 'high')"))  # fmt: skip


@_metric("false_alarm_share", "alerts:read")
def _false(s: Any, p: Period) -> Value:
    bad, judged, rest = _ask("ch", f"SELECT countIf(status = 'false_positive'), countIf(status IN ('resolved', 'false_positive')), countIf(status IN ('new', 'investigating')) "
                             f"FROM {_ALERTS} WHERE created_at >= :a", s, p)[0]  # fmt: skip
    return share(bad, judged, "Nobody judged an alert of this period yet.", not_judged=rest)


# --- cases ----------------------------------------------------------------------------------------

_metric("cases_opened", "cases:read")(
    _count("pg", "SELECT count(*) FROM cases WHERE created_at >= :a AND created_at < :b")
)
_metric("cases_closed", "cases:read")(
    _count("pg", "SELECT count(*) FROM cases WHERE closed_at >= :a AND closed_at < :b")
)
_metric("cases_open", "cases:read")(
    _count(
        "pg",
        "SELECT count(*) FROM cases WHERE created_at < :b AND (closed_at IS NULL OR closed_at >= :b)",
    )
)
_metric("cases_reopened", "cases:read")(_count("pg", "SELECT count(*) FROM case_activity WHERE kind = 'status' AND text LIKE 'closed to %%' AND ts >= :a AND ts < :b"))  # fmt: skip


@_metric("case_assignment", "cases:read")
def _assigned(s: Any, p: Period) -> Value:
    rows = _ask("pg", "SELECT extract(epoch FROM (SELECT min(a.ts) FROM case_activity a WHERE a.case_id = c.id AND a.kind = 'assignee') - c.created_at)::float / 60, c.assignee FROM cases c "
                "WHERE c.created_at >= :a AND c.created_at < :b", s, p)  # fmt: skip
    # Somebody was chosen when the case was made: no time passed.
    done = [r[0] if r[0] is not None else 0.0 for r in rows if r[0] is not None or r[1]]
    return spread(
        done,
        "No case of this period has a person." if rows else "No case was opened.",
        nobody=len(rows) - len(done),
    )


def _case_time(column: str) -> Work:
    def work(s: Any, p: Period) -> Value:
        levels = s.service_levels.levels()
        cases = s.pg.all(
            "SELECT * FROM cases WHERE created_at >= %s AND created_at < %s", [p.start, p.end]
        )
        pauses = s.service_levels._pauses([c["id"] for c in cases])
        elapsed, business, paused = [], [], 0
        for case in cases:
            if case[column] is None:
                continue
            spans: list[tuple[datetime, datetime | None]] = [
                (x["started_at"], x["ended_at"]) for x in pauses[case["id"]]
            ]
            paused += bool(spans)
            elapsed.append((case[column] - case["created_at"]).total_seconds() / 60)
            calendar = None if case["severity"] in levels.around_the_clock else levels.calendar
            business.append(counted_minutes(case["created_at"], case[column], spans, calendar))
        found = spread(
            elapsed,
            "No case of this period reached this step." if cases else "No case was opened.",
            not_reached=len(cases) - len(elapsed),
            with_pauses=paused,
        )
        found.business_median = spread(business, "").median
        return found

    return work


for _name, _column in (("case_acknowledgment", "acknowledged_at"), ("case_containment", "contained_at"), ("case_recovery", "recovered_at"), ("case_closure", "closed_at")):  # fmt: skip
    _metric(_name, "cases:read")(_case_time(_column))


@_metric("service_level_share", "cases:read")
def _level(s: Any, p: Period) -> Value:
    if not s.service_levels.levels().is_enabled:
        return unknown("Service levels are off.")
    rows = s.service_levels.report(p.start, p.end)["rows"]
    good, late = sum(r["in_time"] for r in rows), sum(r["late"] for r in rows)
    return share(
        good,
        good + late,
        "No step with a target is done yet.",
        still_running=sum(r["running"] for r in rows),
        not_written_down=sum(r["missing"] for r in rows),
    )


# --- sources --------------------------------------------------------------------------------------


@_metric("source_coverage", "sources:read")
def _sources(s: Any, p: Period) -> Value:
    expected = {
        r[0]
        for r in _ask(
            "ch",
            "SELECT name FROM {app}.log_sources FINAL WHERE NOT is_deleted AND is_enabled",
            s,
            p,
        )
    }
    seen = {
        r[0]
        for r in _ask(
            "ch",
            "SELECT source_name FROM {an}.source_activity WHERE hour >= toStartOfHour(:a) AND hour < :b GROUP BY source_name HAVING sum(events) > sum(unparsed)",
            s,
            p,
        )
    }
    return share(
        len(expected & seen),
        len(expected),
        "No log source is set up.",
        not_expected=len(seen - expected),
    )


@_metric("records_readable", "sources:read")
def _readable(s: Any, p: Period) -> Value:
    events, bad = _ask(
        "ch",
        "SELECT sum(events), sum(unparsed) FROM {an}.source_activity WHERE hour >= toStartOfHour(:a) AND hour < :b",
        s,
        p,
    )[0]
    return share(events - bad, events, "Nothing was received.")


@_metric("events_received", "sources:read")
def _events(s: Any, p: Period) -> Value:
    found = _ask(
        "ch",
        "SELECT sum(events), count() FROM {an}.source_activity WHERE hour >= toStartOfHour(:a) AND hour < :b",
        s,
        p,
    )[0]
    return (
        Value(value=found[0])
        if found[1]
        else unknown("Nothing was received. That can also be a fault of the sources.")
    )


@_metric("delivery_share", "sources:read")
def _delivery(s: Any, p: Period) -> Value:
    rows = _ask(
        "pg",
        "SELECT count(*), count(*) FILTER (WHERE found_at IS NOT NULL) FROM canary_runs WHERE sent_at >= :a AND sent_at < least(:b, :now - interval '10 minutes')",
        s,
        p,
    )[0]
    return share(rows[1], rows[0], "The test events are off, so delivery is not proven.")


@_metric("payment_loss", "sources:read")
def _loss(s: Any, p: Period) -> Value:
    rows = _ask(
        "pg",
        "SELECT figures#>>'{claim,records}', figures->>'records' FROM reconciliations WHERE business_date >= :a::date AND business_date <= :b::date",
        s,
        p,
    )
    good = [(int(a), int(b or 0)) for a, b in rows if a not in (None, "", "None")]
    if not good:
        return Value(
            status="unknown",
            note="No payment system said how many records it sent.",
            beside={"without_statement": len(rows)},
        )
    return Value(
        value=sum(max(0, a - b) for a, b in good),
        count=len(good),
        beside={"without_statement": len(rows) - len(good)},
    )


_TIMES = "FROM {an}.security_events WHERE received_at >= :a AND received_at < :b"


@_metric("late_events", "sources:read")
def _late(s: Any, p: Period) -> Value:
    late, dated, none = _ask("ch", "SELECT countIf(received_at > timestamp + INTERVAL 1 HOUR), countIf(timestamp != received_at), "
                             f"countIf(timestamp = received_at) {_TIMES}", s, p)[0]  # fmt: skip
    return share(late, dated, "No event was received.", without_time=none)


def _of_events(condition: str) -> Work:
    def work(s: Any, p: Period) -> Value:
        found, everything = _ask("ch", f"SELECT countIf({condition}), count() {_TIMES}", s, p)[0]
        return (
            Value(value=found, denominator=everything)
            if everything
            else unknown("No event was received.")
        )

    return work


_metric("clock_anomalies", "sources:read")(
    _of_events(
        "timestamp > received_at + INTERVAL 2 MINUTE OR mapContains(fields, 'original_timestamp')"
    )
)
_metric("events_without_time", "sources:read")(
    _of_events("timestamp = received_at AND NOT mapContains(fields, 'original_timestamp')")
)

# --- rules ----------------------------------------------------------------------------------------

for _name, _test in {
    "rules_mapped": lambda r: bool(r.mitre), "rules_enabled": lambda r: r.is_enabled, "rules_supplied": lambda r: r.is_enabled and r.is_fed,
    "rules_evaluated": lambda r: r.is_enabled and r.is_evaluated, "rules_tested": lambda r: r.is_tested,
}.items():  # fmt: skip
    _metric(_name, "detections:read")(
        lambda s, p, test=_test: Value(value=sum(1 for r in s.health.rule_states() if test(r)), denominator=len(s.health.rule_states())))  # type: ignore[misc]  # fmt: skip


@_metric("recall", "detections:read")
def _recall(s: Any, p: Period) -> Value:
    row = s.pg.one("SELECT measured FROM control_results WHERE control = 'DET-04' AND method = 'manual' AND reviewed_at IS NOT NULL AND measured_at >= %s AND measured_at < %s "
                   "ORDER BY measured_at DESC LIMIT 1", [p.start, p.end])  # fmt: skip
    if row is None or not row["measured"].get("population"):
        return unknown(
            "No exercise with a known truth was written down, so nobody can say how much was missed."
        )
    return share(row["measured"]["passed"], row["measured"]["population"], "")


_metric("suppressed", "detections:read")(
    _count(
        "pg",
        "SELECT count(*) FROM notifications WHERE status = 'silenced' AND created_at >= :a AND created_at < :b",
    )
)


@_metric("automation_confirmed", "response:read")
def _confirmed(s: Any, p: Period) -> Value:
    good, real, simulated = _ask("pg", "SELECT count(*) FILTER (WHERE mode <> 'simulation' AND status = 'done'), count(*) FILTER (WHERE mode <> 'simulation' AND status IN ('done', 'failed', 'rolled_back')), "
                                 "count(*) FILTER (WHERE mode = 'simulation') FROM response_actions WHERE requested_at >= :a AND requested_at < :b", s, p)[0]  # fmt: skip
    return share(good, real, "No real action ended in this period.", simulated=simulated)


# --- governance -----------------------------------------------------------------------------------

_metric("report_failures", "reports:read")(
    _count(
        "pg",
        "SELECT count(*) FROM report_runs WHERE status = 'failed' AND made_at >= :a AND made_at < :b",
    )
)
_metric("findings_open", "compliance:read")(
    _count("pg", "SELECT count(*) FROM findings WHERE status <> 'closed'")
)


@_metric("controls_passed", "compliance:read")
def _passed(s: Any, p: Period) -> Value:
    found = s.compliance.overview(p.now)["score"]
    states = found["states"]
    return share(states.get("passed", 0), found["applicable"], "No control applies.", failed=states.get("failed", 0),
                 unknown=sum(states.get(n, 0) for n in ("unknown", "stale", "untested", "partial")))  # fmt: skip


@_metric("evidence_fresh", "compliance:read")
def _fresh(s: Any, p: Period) -> Value:
    found = s.compliance.overview(p.now)["score"]
    states = found["states"]
    return share(
        sum(states.get(n, 0) for n in ("passed", "failed", "partial")),
        found["applicable"],
        "No control applies.",
    )


@_metric("findings_late", "compliance:read")
def _overdue(s: Any, p: Period) -> Value:
    late, none = _ask(
        "pg",
        "SELECT count(*) FILTER (WHERE due_at < :now), count(*) FILTER (WHERE due_at IS NULL) FROM findings WHERE status <> 'closed'",
        s,
        p,
    )[0]
    return Value(value=late, beside={"without_date": none})


_metric("deadlines_missed", "compliance:read")(_count("pg", "SELECT count(*) FROM notification_duties WHERE status <> 'not_needed' AND deadline >= :a AND deadline < least(:b, :now) AND (sent_at IS NULL OR sent_at > deadline)"))  # fmt: skip


@_metric("weaknesses_exploited", "assets:read")
def _exploited(s: Any, p: Period) -> Value:
    open_, every = _ask(
        "pg",
        "SELECT count(*) FILTER (WHERE status = 'open' AND exploited), count(*) FROM asset_vulnerabilities",
        s,
        p,
    )[0]
    return Value(value=open_) if every else unknown("No scanner result was read.")


_metric("ai_questions", "audit:read")(
    _count("pg", "SELECT count(*) FROM ai_log WHERE ts >= :a AND ts < :b")
)


@_metric("ai_accepted", "audit:read")
def _accepted(s: Any, p: Period) -> Value:
    good, judged, waiting = _ask("pg", "SELECT count(*) FILTER (WHERE status = 'accepted'), count(*) FILTER (WHERE decided_at IS NOT NULL), count(*) FILTER (WHERE decided_at IS NULL) "
                                 "FROM ai_drafts WHERE created_at >= :a AND created_at < :b", s, p)[0]  # fmt: skip
    return share(good, judged, "Nobody judged a draft in this period.", waiting=waiting)


@_metric("ai_cost", "audit:read")
def _cost(s: Any, p: Period) -> Value:
    cost, every, unclear = _ask(
        "pg",
        "SELECT sum(cost)::float, count(*), count(*) FILTER (WHERE NOT usage_known) FROM ai_log WHERE ts >= :a AND ts < :b",
        s,
        p,
    )[0]
    return (
        Value(value=cost or 0.0, count=every, beside={"use_not_reported": unclear})
        if every
        else unknown("No language model was asked.")
    )


@_metric("stored_bytes", "sources:read")
def _stored(s: Any, p: Period) -> Value:
    rows = _ask(
        "pg",
        "SELECT stored_bytes FROM usage_daily WHERE day >= :a::date AND day <= :b::date ORDER BY day DESC LIMIT 1",
        s,
        p,
    )
    return (
        Value(value=rows[0][0])
        if rows
        else unknown("Daily use is counted after the first whole day.")
    )


STATES = {"alerts_open", "urgent_unassigned", "rules_mapped", "rules_enabled", "rules_supplied", "rules_evaluated", "rules_tested", "controls_passed",
          "evidence_fresh", "findings_open", "findings_late", "weaknesses_exploited", "stored_bytes"}  # fmt: skip


def measure(
    name: str,
    services: Any,
    period: Period,
    permissions: frozenset[Permission],
    *,
    compare: bool = False,
) -> Value:
    """One figure, and the same for the time before where that makes sense."""
    needs, work = WORK[name]
    if lacking := [n for n in needs if n not in permissions]:
        return Value(
            id=name, status="denied", note=f"You need the right {', '.join(lacking)} to see this."
        )
    found = work(services, period)
    found.id = name
    if compare and name not in STATES and found.value is not None:
        span: timedelta = period.end - period.start
        found.before = work(services, Period(period.start - span, period.start, period.now)).value
    return found
