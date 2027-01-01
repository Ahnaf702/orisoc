"""Runs detection rules over stored events and turns the results into alerts.

ClickHouse does the counting, in small time buckets per group. This module then slides the
rule's window over those buckets. That finds bursts wherever they start, and gives the same
answer for a minute of live data and for a day of history.
"""

import bisect
import logging
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.errors import AppError
from app.siem.alerts import ENTITY_FIELDS, OPEN, Alert, AlertService, Evidence
from app.siem.detections import Absence, FirstSeen, Rule, RuleService, Threshold
from app.siem.detections import Sequence as SequenceLogic
from app.siem.matcher import compile_terms
from app.siem.query import SqlBuilder, column, field_query, parse_query
from app.siem.risk import alert_risk
from app.siem.schema import FIELDS

if TYPE_CHECKING:
    from app.siem.assets import AssetService
    from app.siem.behavior import BehaviorService

logger = logging.getLogger("engine")

MAX_ALERTS_PER_RUN = 50
PREVIEW_ROWS = 50
MAX_BUCKETS = 500_000
MAX_DISTINCT = 1000
SEPARATOR = " | "


@dataclass(frozen=True)
class Bucket:
    first: datetime
    last: datetime
    count: int
    amount: int = 0
    values: frozenset[str] = frozenset()


@dataclass
class Episode:
    """One continuous period in which a group met a rule."""

    key: tuple[str, ...]
    first: datetime
    last: datetime
    evidence: list[tuple[str, str]] = field(default_factory=list)  # label, query
    suffix: str = ""


# --- pure logic: easy to test without a database ---------------------------------------------


def sliding_threshold(
    buckets: Sequence[Bucket], *, metric: str, threshold: int, window: timedelta
) -> list[tuple[datetime, datetime]]:
    """Periods in which some window holds at least the threshold. Overlapping ones are joined."""
    found: list[tuple[datetime, datetime]] = []
    start = total = 0
    seen: Counter[str] = Counter()
    for bucket in buckets:
        if metric == "distinct":
            seen.update(bucket.values)
        total += bucket.amount if metric == "sum" else bucket.count
        while bucket.last - buckets[start].first > window:
            old = buckets[start]
            total -= old.amount if metric == "sum" else old.count
            if metric == "distinct":
                seen.subtract(old.values)
                seen += Counter()  # drops zero counts
            start += 1
        reached = len(seen) if metric == "distinct" else total
        if reached >= threshold:
            period = (buckets[start].first, bucket.last)
            if found and period[0] <= found[-1][1] + window:
                found[-1] = (found[-1][0], period[1])
            else:
                found.append(period)
    return found


def match_sequence(
    steps: Sequence[Sequence[Bucket]], counts: Sequence[int], window: timedelta
) -> list[tuple[datetime, datetime]]:
    """Periods in which every step was reached in order, all within one window."""
    found: list[tuple[datetime, datetime]] = []
    first_step = steps[0]
    start = total = 0
    for bucket in first_step:
        total += bucket.count
        # The latest possible start leaves the most time for the steps that follow.
        while total - first_step[start].count >= counts[0]:
            total -= first_step[start].count
            start += 1
        if total < counts[0]:
            continue
        begin, moment = first_step[start].first, bucket.last
        deadline = begin + window
        if moment > deadline:
            continue
        reached = _reach_all(steps[1:], counts[1:], moment, deadline)
        if reached is None:
            continue
        if found and begin <= found[-1][1]:
            found[-1] = (found[-1][0], max(found[-1][1], reached))
        else:
            found.append((begin, reached))
    return found


def _reach_all(
    steps: Sequence[Sequence[Bucket]], counts: Sequence[int], after: datetime, deadline: datetime
) -> datetime | None:
    for step, needed in zip(steps, counts, strict=True):
        moment = _reach(step, needed, after, deadline)
        if moment is None:
            return None
        after = moment
    return after


def _reach(
    step: Sequence[Bucket], needed: int, after: datetime, deadline: datetime
) -> datetime | None:
    index = bisect.bisect_left([b.last for b in step], after)
    total = 0
    for bucket in step[index:]:
        if bucket.first > deadline:
            return None
        total += bucket.count
        if total >= needed:
            moment = max(bucket.first, after) if needed == 1 else bucket.last
            return moment if moment <= deadline else None
    return None


def without(
    seen: Sequence[Bucket], expected: Sequence[Bucket], *, direction: str, window: timedelta,
    until: datetime,
) -> list[tuple[datetime, datetime]]:  # fmt: skip
    """Moments at which something happened and the expected event did not come within the window.
    A moment whose window is still open is left for a later run."""
    times = sorted({t for b in expected for t in (b.first, b.last)})
    found = []
    for bucket in seen:
        start, end = (
            (bucket.first, bucket.last + window)
            if direction == "after"
            else (bucket.first - window, bucket.last)
        )
        if end > until:
            continue
        index = bisect.bisect_left(times, start)
        if index == len(times) or times[index] > end:
            found.append((bucket.first, bucket.last))
    return found


def merge_episodes(episodes: Iterable[Episode], gap: timedelta) -> list[Episode]:
    """Join episodes of one group that are closer together than the suppression time."""
    merged: dict[tuple[str, ...], list[Episode]] = defaultdict(list)
    for episode in sorted(episodes, key=lambda e: e.first):
        group = merged[episode.key]
        if group and episode.first <= group[-1].last + gap:
            group[-1].last = max(group[-1].last, episode.last)
        else:
            group.append(episode)
    return [e for group in merged.values() for e in group]


def _total(name: str) -> str:
    """The sum of a field. What is no number counts as nothing."""
    if name in FIELDS:
        return f"sum(e.{name})"
    return f"toUInt64(sum(greatest(toFloat64OrZero({column(name)}), 0)))"


# --- queries ---------------------------------------------------------------------------------


class Evaluator:
    """Finds episodes for one rule in a period. Reads only."""

    def __init__(self, db: Database, lateness: timedelta = timedelta()) -> None:
        self.db = db
        self.table = f"{db.analytics}.security_events AS e"
        self.lateness = lateness  # how long an expected event may still be on its way

    def evaluate(self, rule: Rule, start: datetime, end: datetime) -> list[Episode]:
        logic = rule.effective
        if isinstance(logic, Threshold):
            return self._threshold(logic, start, end)
        if isinstance(logic, SequenceLogic):
            return self._sequence(logic, start, end)
        if isinstance(logic, Absence):
            return self._absence(logic, start, end)
        return self._first_seen(logic, start, end)

    @staticmethod
    def _range(sql: SqlBuilder, start: datetime, end: datetime) -> str:
        kind = "DateTime64(3, 'UTC')"
        return f"e.timestamp >= {sql.bind(start, kind)} AND e.timestamp <= {sql.bind(end, kind)}"

    def _threshold(self, t: Threshold, start: datetime, end: datetime) -> list[Episode]:
        sql = SqlBuilder(period=(start, end))
        window = timedelta(minutes=t.window_minutes)
        where = [self._range(sql, start, end), sql.where(parse_query(t.query))]
        where += [f"toString({column(g)}) NOT IN ('', '0')" for g in t.group_by]
        clause = " AND ".join(where)
        keys = ", ".join(f"toString({column(g)})" for g in t.group_by) or "''"
        filled, total = "", "count()"
        if t.metric == "sum":
            total = _total(t.field)
        elif t.metric == "distinct":
            filled = f"toString({column(t.field)}), toString({column(t.field)}) NOT IN ('', '0')"
            total = f"uniqExactIf({filled})"
        amount = total if t.metric == "sum" else "0"
        values = (
            f"groupUniqArrayIf({MAX_DISTINCT})({filled})"
            if t.metric == "distinct"
            else "emptyArrayString()"
        )
        # A bucket is a thirtieth of the window, so times are exact to about three percent.
        seconds = max(1, t.window_minutes * 2)
        rows = self.db.query(
            f"SELECT [{keys}] AS k, min(e.timestamp), max(e.timestamp), count(), "
            f"{amount} AS amount, {values} AS seen FROM {self.table} WHERE {clause} "
            f"AND [{keys}] IN (SELECT [{keys}] FROM {self.table} WHERE {clause} "
            f"GROUP BY [{keys}] HAVING {total} >= {sql.bind(t.threshold, 'UInt64')} LIMIT 10000) "
            f"GROUP BY k, toStartOfInterval(e.timestamp, INTERVAL {seconds} SECOND) "
            f"ORDER BY k, min(e.timestamp) LIMIT {MAX_BUCKETS}",
            sql.params,
        ).rows
        groups: dict[tuple[str, ...], list[Bucket]] = defaultdict(list)
        for key, first, last, count, quantity, seen in rows:
            groups[tuple(key)].append(
                Bucket(first, last, int(count), int(quantity), frozenset(seen))
            )
        episodes = []
        for key, buckets in groups.items():
            query = self._with_key(t.query, t.group_by, key)
            episodes += [
                Episode(key if t.group_by else (), first, last, [("Matching events", query)])
                for first, last in sliding_threshold(
                    buckets, metric=t.metric, threshold=t.threshold, window=window
                )
            ]
        return episodes

    def _sequence(self, s: SequenceLogic, start: datetime, end: datetime) -> list[Episode]:
        sql = SqlBuilder(period=(start, end))
        period = self._range(sql, start, end)
        conditions = [
            f"{period} AND {sql.where(parse_query(step.query))} "
            f"AND toString({column(step.by)}) NOT IN ('', '0')"
            for step in s.steps
        ]
        # Only values that reach every step are worth fetching.
        candidates = " INTERSECT ".join(
            f"SELECT toString({column(step.by)}) FROM {self.table} WHERE {condition} "
            f"GROUP BY toString({column(step.by)}) HAVING count() >= {step.count}"
            for step, condition in zip(s.steps, conditions, strict=True)
        )
        rows = self.db.query(
            " UNION ALL ".join(
                f"SELECT toString({column(step.by)}) AS k, {index} AS step, min(e.timestamp) AS a, "
                f"max(e.timestamp) AS b, count() AS n FROM {self.table} WHERE {condition} "
                f"AND k IN ({candidates}) "
                "GROUP BY k, toStartOfInterval(e.timestamp, INTERVAL 1 SECOND)"
                for index, (step, condition) in enumerate(zip(s.steps, conditions, strict=True))
            ),
            sql.params,
        ).rows
        groups: dict[str, list[list[Bucket]]] = defaultdict(lambda: [[] for _ in s.steps])
        for key, index, first, last, count in rows:
            groups[key][index].append(Bucket(first, last, int(count)))
        episodes = []
        for key, steps in groups.items():
            for step_buckets in steps:
                step_buckets.sort(key=lambda b: b.first)
            if not all(steps):
                continue
            evidence = [
                (f"Step {i}", f"{step.query} {field_query(step.by, key)}")
                for i, step in enumerate(s.steps, start=1)
            ]
            episodes += [
                Episode((key,), first, last, list(evidence))
                for first, last in match_sequence(
                    steps, [step.count for step in s.steps], timedelta(minutes=s.window_minutes)
                )
            ]
        return episodes

    def _absence(self, a: Absence, start: datetime, end: datetime) -> list[Episode]:
        window = timedelta(minutes=a.window_minutes)
        other = a.expected_by or a.by
        earliest = start - window if a.direction == "before" else start
        groups: dict[str, tuple[list[Bucket], list[Bucket]]] = defaultdict(lambda: ([], []))
        sql = SqlBuilder(period=(start, end))
        trigger = (
            f"{self._range(sql, start, end)} AND {sql.where(parse_query(a.query))} "
            f"AND toString({column(a.by)}) NOT IN ('', '0')"
        )
        expected = (
            f"{self._range(sql, earliest, end)} AND {sql.where(parse_query(a.expected))} "
            f"AND toString({column(other)}) IN (SELECT toString({column(a.by)}) FROM {self.table} "
            f"WHERE {trigger})"
        )
        rows = self.db.query(
            " UNION ALL ".join(
                f"SELECT toString({column(by)}) AS k, {part} AS part, min(e.timestamp) AS first, "
                f"max(e.timestamp) AS last, count() AS n FROM {self.table} WHERE {condition} "
                "GROUP BY k, toStartOfInterval(e.timestamp, INTERVAL 1 SECOND)"
                for part, (by, condition) in enumerate(((a.by, trigger), (other, expected)))
            )
            + f" LIMIT {MAX_BUCKETS}",
            sql.params,
        ).rows
        for key, part, first, last, count in rows:
            groups[key][part].append(Bucket(first, last, int(count)))
        episodes = []
        for key, (seen, came) in groups.items():
            seen.sort(key=lambda b: b.first)
            query = f"{a.query} {field_query(a.by, key)}"
            note = f"Expected {a.direction} it, but missing: {a.expected}"
            episodes += [
                Episode((key,), first, last, [(note, query)])
                for first, last in without(
                    seen, came, direction=a.direction, window=window, until=end - self.lateness
                )
            ]
        return episodes

    def _first_seen(self, f: FirstSeen, start: datetime, end: datetime) -> list[Episode]:
        sql = SqlBuilder(period=(start, end))
        condition = f"{sql.where(parse_query(f.query))} AND toString({column(f.field)}) != ''"
        group = f"toString({column(f.group_by)})" if f.group_by else "''"
        if f.group_by:
            condition += f" AND {group} != ''"
        now = self._range(sql, start, end)
        history = self._range(sql, start - timedelta(days=f.history_days), start)
        value = f"toString({column(f.field)})"
        past = f"FROM {self.table} WHERE {history} AND {condition}"
        rows = self.db.query(
            f"SELECT {group} AS g, {value} AS v, min(e.timestamp), max(e.timestamp) "
            f"FROM {self.table} WHERE {now} AND {condition} "
            f"AND ({group}, {value}) NOT IN (SELECT {group}, {value} {past}) "
            # Without any history everything would be new, so a new group starts silently.
            f"AND {group} IN (SELECT {group} {past}) GROUP BY g, v LIMIT 1000",
            sql.params,
        ).rows
        episodes = []
        for group_value, found, first, last in rows:
            names = [f.group_by, f.field] if f.group_by else [f.field]
            key = (group_value, found) if f.group_by else (found,)
            episodes.append(
                Episode(key, first, last,
                        [("Matching events", self._with_key(f.query, names, key))])
            )  # fmt: skip
        return episodes

    @staticmethod
    def _with_key(query: str, names: Sequence[str], key: Sequence[str]) -> str:
        parts = [query, *(field_query(n, v) for n, v in zip(names, key, strict=False) if n)]
        return " ".join(parts)

    def count(self, query: str, start: datetime, end: datetime) -> int:
        sql = SqlBuilder(period=(start, end))
        where = f"{self._range(sql, start, end)} AND {sql.where(parse_query(query))}"
        result = self.db.query(f"SELECT count() FROM {self.table} WHERE {where}", sql.params)
        return int(result.rows[0][0])

    def entities(
        self, queries: Sequence[str], start: datetime, end: datetime
    ) -> tuple[dict[str, list[str]], int]:
        """Everything that the events behind an alert have in common with other events."""
        sql = SqlBuilder(period=(start, end))
        period = self._range(sql, start, end)
        any_step = " OR ".join(f"({sql.where(parse_query(q))})" for q in queries)
        fields = ", ".join(
            f"arrayFilter(v -> v != '', topK(20)(toString(e.{name}))) AS x_{name}"
            for name in ENTITY_FIELDS
        )
        row = self.db.query(
            f"SELECT {fields}, max(e.threat_score) AS score FROM {self.table} "
            f"WHERE {period} AND ({any_step})",
            sql.params,
        ).dicts()[0]
        found = {name: list(row[f"x_{name}"]) for name in ENTITY_FIELDS if row[f"x_{name}"]}
        return found, int(row["score"])


# --- the engine ------------------------------------------------------------------------------

KIND_FIELDS = ("source_type", "source_name", "category", "action", "outcome", "severity")
_STATE = ["rule_id", "evaluated_to", "last_run", "duration_ms", "alerts", "error", "version"]


class Engine:
    def __init__(
        self, db: Database, settings: IntelSettings, *,
        assets: "AssetService | None" = None, behavior: "BehaviorService | None" = None,
    ) -> None:  # fmt: skip
        self.db = db
        self.settings = settings
        self.assets = assets
        self.behavior = behavior
        self.rules = RuleService(db)
        self.alerts = AlertService(db)
        self.evaluator = Evaluator(db, timedelta(seconds=settings.detection_lateness_seconds))
        self.state_table = f"{db.app}.rule_state"
        # The urgent pass and the minutely one can meet at the same rule. Without this, both
        # could raise the same alert.
        self._locks: dict[UUID, threading.Lock] = defaultdict(threading.Lock)

    def run_urgent(self, now: datetime | None = None) -> list[Alert]:
        """Only the rules that are marked as urgent. Same definition, same position, same alerts:
        the minutely pass looks at them too, and finds what arrived late."""
        rules = [r for r in self.rules.all() if r.is_enabled and r.evaluation == "urgent"]
        return self._run(rules, now or datetime.now(UTC)) if rules else []

    def run_all(self, now: datetime | None = None) -> list[Alert]:
        """Evaluate every enabled rule once. Returns alerts that are new."""
        rules = [r for r in self.rules.all() if r.is_enabled]
        return self._run(rules, now or datetime.now(UTC), look_back=True)

    def _run(self, rules: list[Rule], now: datetime, *, look_back: bool = False) -> list[Alert]:
        positions = {
            row[0]: row[1]
            for row in self.db.query(
                f"SELECT rule_id, evaluated_to FROM {self.state_table} FINAL", account="rw"
            ).rows
        }
        since = min(positions.values(), default=None)
        late = self._oldest_arrival(since, now) if since and look_back else None
        created: list[Alert] = []
        states: list[list[Any]] = []
        kinds = self._kinds(now)
        for rule in rules:
            started = time.perf_counter()
            new: list[Alert] = []
            error = ""
            position = positions.get(rule.id)
            evaluated_to = now
            try:
                start = min(position, late) if position and late else position
                if self._can_match(rule, kinds, start or now - self._backfill):
                    with self._locks[rule.id]:
                        new, error = self.run_rule(rule, start, now)
            except AppError as exc:
                error = exc.message
                # Try the same period again next time, unless it is getting too long.
                oldest = now - timedelta(hours=max(1, self.settings.detection_backfill_hours))
                evaluated_to = max(position or oldest, oldest)
                logger.error("rule_failed", extra={"rule": rule.name, "code": exc.code})
            created += new
            states.append(
                [rule.id, evaluated_to, datetime.now(UTC),
                 round((time.perf_counter() - started) * 1000), len(new), error, time.time_ns()]
            )  # fmt: skip
        # One insert for all rules: 300 small ones would take longer than the rules. When this
        # service stops before it, the same period is looked at again, and no alert repeats.
        if states:
            self.db.insert(self.state_table, states, _STATE)
        return created

    @property
    def _backfill(self) -> timedelta:
        return timedelta(hours=self.settings.detection_backfill_hours)

    def _kinds(self, now: datetime) -> dict[datetime, list[dict[str, Any]]]:
        """Which kinds of events there were in each hour, from the small hourly table."""
        rows = self.db.query(
            f"SELECT DISTINCT hour, {', '.join(KIND_FIELDS)} "
            f"FROM {self.db.analytics}.security_hourly WHERE hour >= {{start:DateTime('UTC')}}",
            {"start": now - self._backfill - timedelta(hours=26)},
        ).rows
        kinds: dict[datetime, list[dict[str, Any]]] = defaultdict(list)
        for hour, *values in rows:
            kinds[hour].append(dict(zip(KIND_FIELDS, values, strict=True)))
        return kinds

    def _can_match(
        self, rule: Rule, kinds: dict[datetime, list[dict[str, Any]]], start: datetime
    ) -> bool:
        """False when no event of the period can match, so the query is not worth running. With
        more than a hundred rules, most look for something that has not happened at all."""
        logic = rule.effective
        window = 1440 if isinstance(logic, FirstSeen) else logic.window_minutes
        earliest = start - timedelta(
            minutes=window + 60, seconds=self.settings.detection_lateness_seconds
        )
        present = [k for hour, found in kinds.items() if hour >= earliest for k in found]
        steps = logic.steps if isinstance(logic, SequenceLogic) else [logic]
        queries = [step.query for step in steps]
        return all(any(compile_terms(q, KIND_FIELDS)(k) for k in present) for q in queries)

    def _oldest_arrival(self, since: datetime, now: datetime) -> datetime | None:
        """The time of the oldest event that was stored since the last run.

        Cloud logs come minutes late, and a collector sends hours of logs after an outage. The
        rules look at that period again. Alerts that exist already do not repeat."""
        oldest = now - timedelta(hours=self.settings.detection_backfill_hours)
        row = self.db.query(
            f"SELECT count(), min(timestamp) FROM {self.db.analytics}.security_events "
            "WHERE inserted_at >= {since:DateTime('UTC')} "
            "AND timestamp >= {oldest:DateTime64(3, 'UTC')}",
            {"since": since - timedelta(minutes=1), "oldest": oldest},
        ).rows[0]
        return row[1] if row[0] else None

    def run_rule(
        self, rule: Rule, position: datetime | None, now: datetime
    ) -> tuple[list[Alert], str]:
        start = position or now - timedelta(hours=self.settings.detection_backfill_hours)
        # Logs arrive late, and a burst can start before the last run.
        start -= timedelta(seconds=self.settings.detection_lateness_seconds)
        if not isinstance(rule.logic, FirstSeen):
            start -= timedelta(minutes=rule.logic.window_minutes)
        gap = timedelta(minutes=rule.suppress_minutes)
        episodes = merge_episodes(self.evaluator.evaluate(rule, start, now), gap)
        error = ""
        if len(episodes) > MAX_ALERTS_PER_RUN:
            error = (
                f"{len(episodes)} groups matched in one run. Only the latest "
                f"{MAX_ALERTS_PER_RUN} became alerts. Make the rule more specific."
            )
            episodes = sorted(episodes, key=lambda e: e.last)[-MAX_ALERTS_PER_RUN:]
        created = []
        for episode in episodes:
            if alert := self._raise(rule, episode, gap):
                created.append(alert)
        return created, error

    def _raise(self, rule: Rule, episode: Episode, gap: timedelta) -> Alert | None:
        """Create an alert, or add to one that is open. Returns only new alerts."""
        key = SEPARATOR.join(episode.key)
        for alert in self.alerts.for_group(rule.id, key, episode.first - gap):
            if episode.first > alert.last_seen + gap:
                continue
            if episode.last <= alert.last_seen:
                return None  # known already
            if alert.status in OPEN:
                self._extend(alert, episode)
                return None
            if episode.first <= alert.last_seen:
                # Closed, and part of this burst was in it. Only what came later is news.
                episode.first = alert.last_seen + timedelta(milliseconds=1)
        return self._create(rule, episode, key)

    def _details(self, episode: Episode, first: datetime, last: datetime) -> dict[str, Any]:
        queries = [q for _, q in episode.evidence]
        entities, score = self.evaluator.entities(queries, first, last)
        if len(queries) > 1:
            # In a sequence the last step matters most: the account that got in, not those tried.
            final, _ = self.evaluator.entities(queries[-1:], first, last)
            for name, values in final.items():
                entities[name] = list(dict.fromkeys(values + entities.get(name, [])))
        evidence = [
            Evidence(label=label, query=query, start=first, end=last,
                     count=self.evaluator.count(query, first, last))
            for label, query in episode.evidence
        ]  # fmt: skip
        return {
            "entities": entities, "evidence": evidence, "threat_score": score,
            "event_count": sum(e.count for e in evidence), "first_seen": first, "last_seen": last,
            **{n: (entities.get(n) or [""])[0] for n in ("src_ip", "dst_ip", "user", "host")},
        }  # fmt: skip

    def _risk(self, severity: str, confidence: int, details: dict[str, Any]) -> dict[str, Any]:
        """How much this alert matters here: the asset, the user and threat intelligence count."""
        asset, unusual = None, 0
        try:
            if self.assets:
                asset = self.assets.for_entity(
                    details["host"], details["src_ip"], details["dst_ip"]
                )
            if self.behavior:
                unusual = max(
                    (self.behavior.risk(kind, details[name])
                     for kind, name in (("user", "user"), ("host", "host"), ("address", "src_ip"))
                     if details[name]), default=0,
                )  # fmt: skip
        except AppError as exc:  # an alert without context is better than none
            logger.warning("risk_context_missing", extra={"code": exc.code})
        risk = alert_risk(
            severity, confidence, threat_score=details["threat_score"], entity_risk=unusual,
            asset=asset["name"] if asset else "", exploited=bool(asset and asset["exploited"]),
            criticality=asset["criticality"] if asset else 2,
        )  # fmt: skip
        return {"risk_score": risk.score, "risk_reasons": risk.reasons}

    def _extend(self, alert: Alert, episode: Episode) -> None:
        first, last = min(alert.first_seen, episode.first), max(alert.last_seen, episode.last)
        details = self._details(episode, first, last)
        details |= self._risk(alert.severity, alert.confidence, details)
        self.alerts.extend(alert.id, details)
        logger.info(
            "alert_extended", extra={"alert": str(alert.id), "events": details["event_count"]}
        )

    def _create(self, rule: Rule, episode: Episode, key: str) -> Alert | None:
        details = self._details(episode, episode.first, episode.last)
        if details["event_count"] == 0:
            return None
        details |= self._risk(rule.severity, rule.confidence, details)
        now = datetime.now(UTC)
        alert = Alert(
            id=uuid4(), rule_id=rule.id, rule_name=rule.name, confidence=rule.confidence,
            title=f"{rule.name}: {key.replace(SEPARATOR, ', ')}" if key else rule.name,
            description=rule.description, severity=rule.severity, status="new", group_key=key,
            mitre=rule.mitre, created_at=now, updated_at=now, **details,
        )  # fmt: skip
        self.alerts.write(alert)
        self.alerts.add_activity(alert.id, "created", "detection", f"Raised by {rule.name}",
                                 {"delay_ms": round((now - episode.last).total_seconds() * 1000),
                                  "evaluation": rule.evaluation, "response": rule.response,
                                  "investigation": rule.investigation,
                                  "false_positives": rule.false_positives})  # fmt: skip
        logger.info("alert_created", extra={"alert": str(alert.id), "title": alert.title,
                                            "severity": alert.severity})  # fmt: skip
        return alert

    def preview(self, rule: Rule, hours: int = 24) -> list[dict[str, Any]]:
        """What a rule would have found, without creating anything."""
        now = datetime.now(UTC)
        episodes = merge_episodes(
            self.evaluator.evaluate(rule, now - timedelta(hours=hours), now),
            timedelta(minutes=rule.suppress_minutes),
        )
        episodes.sort(key=lambda e: e.last, reverse=True)
        return [
            {"group": SEPARATOR.join(e.key), "first_seen": e.first, "last_seen": e.last,
             "query": e.evidence[0][1],
             "events": sum(self.evaluator.count(q, e.first, e.last) for _, q in e.evidence)}
            for e in episodes[:PREVIEW_ROWS]
        ]  # fmt: skip

    # --- log sources that stopped ---

    def check_silent_sources(self, now: datetime | None = None) -> list[Alert]:
        from app.siem.sources import SourceService

        now = now or datetime.now(UTC)
        created = []
        for source in SourceService(self.db).all():
            if not source.silent_minutes or source.last_received is None or not source.is_enabled:
                continue
            if now - source.last_received <= timedelta(minutes=source.silent_minutes):
                continue
            key = f"{source.name}@{source.last_received.isoformat()}"
            if self.alerts.for_group(source.id, key, source.last_received - timedelta(seconds=1)):
                continue
            alert = Alert(
                id=uuid4(), rule_id=source.id, rule_name="Log source stopped",
                title=f"No logs from {source.name}", severity="medium", status="new", group_key=key,
                description=f"Nothing has arrived for more than {source.silent_minutes} minutes. "
                "Attackers sometimes turn logging off, but a network fault is more common.",
                mitre=["T1562"], first_seen=source.last_received, last_seen=source.last_received,
                event_count=0, created_at=now, updated_at=now,
            )  # fmt: skip
            self.alerts.write(alert)
            self.alerts.add_activity(alert.id, "created", "detection", "Raised by the source check")
            created.append(alert)
        return created
