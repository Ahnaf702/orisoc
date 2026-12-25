"""Behavior analytics: what users, hosts and addresses usually do, and what is different today.

Three models, all of which can say why:
  baseline    compares today with the entity's own last weeks (median and spread, which a few
              bad days cannot move much)
  first_time  finds programs that a host has never run, and hours at which a user never signs in
  peers       an isolation forest over all users or hosts of one day, for combinations that no
              single number shows. The explanation names the numbers that stand out most.

A score says how unusual something is, not that it is an attack. Each finding carries a search
that shows the events behind it.
"""

import json
import logging
import math
import time
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.siem.alerts import Alert, AlertService, Evidence
from app.siem.pipeline import NAMESPACE
from app.siem.query import field_query

logger = logging.getLogger("behavior")
EntityKind = Literal["user", "host", "address"]
_FIELD = {"user": "user", "host": "host", "address": "src_ip"}
MIN_DAYS = 5  # of history, before anything is called unusual
MIN_PEERS = 20
MAX_ENTITIES = 20_000
MAX_FINDINGS = 200


@dataclass(frozen=True)
class Feature:
    label: str
    floor: float  # smaller values are never interesting
    query: str
    mitre: tuple[str, ...]
    kinds: tuple[EntityKind, ...] = ("user", "host", "address")


FEATURES: dict[str, Feature] = {
    "logons": Feature("successful logons", 20, "action:logon outcome:success", ("T1078",),
                      ("user", "host")),
    "logon_failures": Feature("failed logons", 15, "action:logon outcome:failure", ("T1110",)),
    "admin_actions": Feature(
        "administrative actions", 10,
        "action:privilege_use,account_created,account_changed,account_deleted,group_member_added,"
        "group_member_removed,password_changed,config_changed,service_installed,task_created,"
        "log_cleared,logging_disabled", ("T1098", "T1548"), ("user", "host")),
    "denied": Feature("denied connections", 50, "action:connection_denied", ("T1046",),
                      ("host", "address")),
    "bytes_out": Feature("bytes sent", 200_000_000, "bytes_out>0", ("T1048",),
                         ("user", "address")),
    "peers": Feature("different computers", 8, "", ("T1021",), ("user",)),
    "destinations": Feature("different destinations", 60, "category:network", ("T1018", "T1071"),
                            ("address",)),
    "ports": Feature("different ports", 30, "category:network", ("T1046",), ("address",)),
    "processes": Feature("different programs", 40, "action:process_start", ("T1059",), ("host",)),
}  # fmt: skip
_NUMBERS = ("logons", "logon_failures", "admin_actions", "denied", "bytes_out", "peers", "ports",
            "processes")  # fmt: skip


@dataclass
class Anomaly:
    kind: EntityKind
    entity: str
    model: str
    feature: str
    day: date
    observed: float
    expected: float
    spread: float
    score: int
    confidence: int
    explanation: str
    query: str
    mitre: list[str] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    @property
    def id(self) -> UUID:
        return uuid5(NAMESPACE, f"{self.day}:{self.kind}:{self.entity}:{self.model}:{self.feature}")


# --- pure logic ------------------------------------------------------------------------------


def deviation(value: float, history: Sequence[float]) -> tuple[float, float, float]:
    """How many spreads a value lies above the usual one: (distance, usual, spread).

    The spread is the median distance from the median, scaled to match a standard deviation. It is
    never smaller than the noise of a count, so 2 instead of 1 is not a discovery."""
    usual = median(history)
    spread = 1.4826 * median(abs(h - usual) for h in history)
    spread = max(spread, math.sqrt(usual + 1), usual * 0.1)
    return (value - usual) / spread, usual, spread


def score_of(distance: float) -> int:
    """4 spreads become 50 points, 8 become 75, and 100 is never reached."""
    return round(100 * (1 - math.exp(-max(0.0, distance) * 0.1733)))


def confidence_of(days: int) -> int:
    """More history makes a finding more certain. Behavior alone never gets above 85."""
    return min(85, 40 + days * 2)


def readable(name: str, value: float) -> str:
    if name == "bytes_out":
        for unit, size in (("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
            if value >= size:
                return f"{value / size:,.1f} {unit}"
        return f"{value:,.0f} bytes"
    return f"{value:,.0f}"


def compare(
    kind: EntityKind, entity: str, day: date, today: dict[str, float],
    history: Sequence[dict[str, float]],
) -> list[Anomaly]:  # fmt: skip
    if len(history) < MIN_DAYS:
        return []
    found = []
    for name, feature in FEATURES.items():
        column = "peers" if name == "destinations" else name
        value = today.get(column, 0)
        if kind not in feature.kinds or value < feature.floor:
            continue
        distance, usual, spread = deviation(value, [h.get(column, 0) for h in history])
        if distance < 4:
            continue
        query = f"{feature.query} {field_query(_FIELD[kind], entity)}".strip()
        found.append(Anomaly(
            kind=kind, entity=entity, model="baseline", feature=name, day=day, observed=value,
            expected=usual, spread=spread, score=score_of(distance),
            confidence=confidence_of(len(history)), query=query, mitre=list(feature.mitre),
            explanation=(
                f"{readable(name, value)} {feature.label} on this day. Usual are "
                f"{readable(name, usual)}, measured over {len(history)} days."
            ),
        ))  # fmt: skip
    return found


def outliers(kind: EntityKind, day: date, vectors: dict[str, dict[str, float]]) -> list[Anomaly]:
    """Entities whose combination of numbers is easy to separate from all others."""
    if len(vectors) < MIN_PEERS:
        return []
    import numpy as np
    from sklearn.ensemble import IsolationForest

    names = list(vectors)
    matrix = np.log1p(np.array([[vectors[n].get(f, 0) for f in _NUMBERS] for n in names]))
    forest = IsolationForest(n_estimators=200, random_state=7).fit(matrix)
    # 0.5 is ordinary, and values near 1 are isolated by very few cuts.
    isolation = -forest.score_samples(matrix)
    typical = float(np.median(isolation))
    center = np.median(matrix, axis=0)
    width = np.maximum(1.4826 * np.median(np.abs(matrix - center), axis=0), 0.35)
    found = []
    for index in np.argsort(-isolation)[:10]:
        value = float(isolation[index])
        distances = (matrix[index] - center) / width
        high = [i for i in np.argsort(-distances) if distances[i] >= 3][:3]
        high = [i for i in high if vectors[names[index]].get(_NUMBERS[i], 0)
                >= FEATURES[_NUMBERS[i]].floor]  # fmt: skip
        if value < 0.62 or value < typical + 0.15 or not high:
            continue
        entity = names[index]
        parts = [
            f"{readable(_NUMBERS[i], vectors[entity][_NUMBERS[i]])} {FEATURES[_NUMBERS[i]].label} "
            f"(the middle is {readable(_NUMBERS[i], math.expm1(center[i]))})" for i in high
        ]  # fmt: skip
        found.append(Anomaly(
            kind=kind, entity=entity, model="peers", feature="combination", day=day,
            observed=round(value, 3), expected=round(typical, 3), spread=0,
            score=min(95, round((value - 0.5) * 220)), confidence=50 if len(names) < 100 else 60,
            query=field_query(_FIELD[kind], entity),
            mitre=list(dict.fromkeys(m for i in high for m in FEATURES[_NUMBERS[i]].mitre)),
            explanation=f"Different from the other {len(names) - 1} {kind}s of this day: "
                        + ", ".join(parts) + ".",
        ))  # fmt: skip
    return found


def combine(anomalies: Sequence[Anomaly]) -> tuple[int, list[str]]:
    """The risk of one entity. The worst finding counts fully, further ones less and less."""
    ordered = sorted(anomalies, key=lambda a: a.score, reverse=True)
    left = 100.0
    for position, anomaly in enumerate(ordered):
        weight = anomaly.score / 100 * anomaly.confidence / 85 * 0.7**position
        left *= 1 - min(weight, 0.95)
    return round(100 - left), [f"{a.score}: {a.explanation}" for a in ordered[:5]]


# --- the service -----------------------------------------------------------------------------

_COLUMNS = ["id", "kind", "entity", "model", "feature", "day", "observed", "expected", "spread",
            "score", "confidence", "explanation", "evidence", "mitre", "first_seen", "last_seen",
            "created_at", "version"]  # fmt: skip
RULE_ID = uuid5(NAMESPACE, "behavior")


class BehaviorService:
    def __init__(self, db: Database, settings: IntelSettings) -> None:
        self.db = db
        self.settings = settings
        self.alerts = AlertService(db)

    # --- analysis ---

    def analyze(self, now: datetime | None = None) -> list[Alert]:
        """Look at the last 24 hours. Repeating it updates the findings of the day."""
        now = now or datetime.now(UTC)
        found: list[Anomaly] = []
        kinds: tuple[EntityKind, ...] = ("user", "host", "address")
        for kind in kinds:
            today, history = self._profiles(kind, now)
            for entity, values in today.items():
                found += compare(kind, entity, now.date(), values, history.get(entity, []))
            if kind != "address":
                found += outliers(kind, now.date(), today)
        found += self._new_programs(now) + self._new_hours(now)
        found.sort(key=lambda a: a.score * a.confidence, reverse=True)
        self._add_times(found[:MAX_FINDINGS], now)
        self._store(found[:MAX_FINDINGS], now)
        created = self._raise(found[:MAX_FINDINGS], now)
        logger.info("behavior_done", extra={"findings": len(found), "alerts": len(created)})
        return created

    def _profiles(
        self, kind: EntityKind, now: datetime
    ) -> tuple[dict[str, dict[str, float]], dict[str, list[dict[str, float]]]]:
        """Numbers per entity for the last 24 hours, and for each 24 hours before that."""
        rows = self.db.query(
            "SELECT h.entity AS entity, intDiv(dateDiff('hour', h.hour, {now:DateTime('UTC')}), 24)"
            " AS age, sum(h.logons), sum(h.logon_failures), sum(h.admin_actions), sum(h.denied), "
            "sum(h.bytes_out), uniqMerge(h.peers), uniqMerge(h.ports), uniqMerge(h.processes) "
            f"FROM {self.db.analytics}.entity_hourly AS h WHERE h.kind = {{kind:String}} "
            "AND h.hour > {start:DateTime('UTC')} AND h.hour <= {now:DateTime('UTC')} "
            f"AND h.entity IN (SELECT entity FROM {self.db.analytics}.entity_hourly "
            "WHERE kind = {kind:String} AND hour > {day:DateTime('UTC')} "
            "AND hour <= {now:DateTime('UTC')} GROUP BY entity "
            f"ORDER BY sum(events) DESC LIMIT {MAX_ENTITIES}) GROUP BY entity, age",
            {"kind": kind, "now": now, "day": now - timedelta(days=1),
             "start": now - timedelta(days=self.settings.behavior_history_days + 1)},
        ).rows  # fmt: skip
        today: dict[str, dict[str, float]] = {}
        history: dict[str, list[dict[str, float]]] = defaultdict(list)
        for entity, age, *numbers in rows:
            values = dict(zip(_NUMBERS, map(float, numbers), strict=True))
            if age == 0:
                today[entity] = values
            else:
                history[entity].append(values)
        return today, history

    def _new_programs(self, now: datetime) -> list[Anomaly]:
        """Programs that this host never started before, and hardly any other host either."""
        events = f"{self.db.analytics}.security_events"
        rows = self.db.query(
            "WITH recent AS (SELECT host, process, count() AS n, min(timestamp) AS a, "
            "max(timestamp) AS b, any(process_path) AS path, any(user) AS who "
            f"FROM {events} WHERE action = 'process_start' AND process != '' AND host != '' "
            "AND timestamp > {day:DateTime64(3, 'UTC')} "
            "AND timestamp <= {now:DateTime64(3, 'UTC')} "
            "GROUP BY host, process), "
            "past AS (SELECT process, uniq(host) AS hosts, groupUniqArray(1000)(host) AS names "
            f"FROM {events} WHERE action = 'process_start' AND process != '' "
            "AND timestamp > {start:DateTime64(3, 'UTC')} "
            "AND timestamp <= {day:DateTime64(3, 'UTC')} "
            "GROUP BY process), "
            "known AS (SELECT host, uniq(toDate(timestamp)) AS days, uniq(process) AS programs "
            f"FROM {events} WHERE action = 'process_start' "
            "AND timestamp > {start:DateTime64(3, 'UTC')} "
            "AND timestamp <= {day:DateTime64(3, 'UTC')} GROUP BY host) "
            "SELECT r.host, r.process, r.n, r.path, r.who, k.days, k.programs, p.hosts, r.a, r.b "
            "FROM recent AS r INNER JOIN known AS k ON k.host = r.host "
            "LEFT JOIN past AS p ON p.process = r.process "
            f"WHERE k.days >= {MIN_DAYS} AND p.hosts <= 1 AND NOT has(p.names, r.host) "
            "ORDER BY p.hosts, k.programs LIMIT 100",
            {"now": now, "day": now - timedelta(days=1),
             "start": now - timedelta(days=self.settings.behavior_history_days + 1)},
        ).rows  # fmt: skip
        return [
            Anomaly(
                kind="host", entity=host, model="first_time", feature=f"program {process}",
                day=now.date(), observed=n, expected=0, spread=0, score=70 if not hosts else 55,
                confidence=confidence_of(days), mitre=["T1059", "T1204.002"],
                query=f"action:process_start {field_query('host', host)} "
                      f"{field_query('process', process)}",
                explanation=f"{host} started {process} for the first time in {days} days"
                            f"{f', as {who}' if who else ''}. No other host runs it."
                            f"{f' Path: {path[:200]}' if path else ''}",
                first_seen=first, last_seen=last,
            )
            for host, process, n, path, who, days, _, hosts, first, last in rows
        ]  # fmt: skip

    def _new_hours(self, now: datetime) -> list[Anomaly]:
        """Successful logons at a time of day at which this user has never signed in."""
        rows = self.db.query(
            "SELECT entity, "
            "groupUniqArrayIf(toHour(hour), hour <= {day:DateTime('UTC')}) AS usual, "
            "uniqIf(toDate(hour), hour <= {day:DateTime('UTC')}) AS days, "
            "groupUniqArrayIf(hour, hour > {day:DateTime('UTC')}) AS recent "
            f"FROM {self.db.analytics}.entity_hourly WHERE kind = 'user' AND logons > 0 "
            "AND hour > {start:DateTime('UTC')} AND hour <= {now:DateTime('UTC')} "
            f"GROUP BY entity HAVING days >= {MIN_DAYS * 2} AND notEmpty(recent) LIMIT 5000",
            {"now": now, "day": now - timedelta(days=1),
             "start": now - timedelta(days=self.settings.behavior_history_days + 1)},
        ).rows  # fmt: skip
        found = []
        for user, usual, days, recent in rows:
            # An hour next to a usual one is not strange: people start early or stay longer.
            near = {(h + d) % 24 for h in usual for d in (-2, -1, 0, 1, 2)}
            odd = sorted(h for h in recent if h.hour not in near)
            if not odd or len(near) >= 22:
                continue
            distance = min(min((odd[0].hour - h) % 24, (h - odd[0].hour) % 24) for h in usual)
            found.append(Anomaly(
                kind="user", entity=user, model="first_time", feature="hour of logon",
                day=now.date(), observed=odd[0].hour, expected=distance, spread=0,
                score=min(75, 35 + distance * 5), confidence=confidence_of(days) - 10,
                query=f"action:logon outcome:success {field_query('user', user)}",
                mitre=["T1078"], first_seen=odd[0], last_seen=odd[-1] + timedelta(hours=1),
                explanation=f"Signed in at {odd[0].hour:02d}:00 UTC. In {days} days with logons, "
                            f"none was within {distance - 1} hours of that time.",
            ))  # fmt: skip
        return found

    @staticmethod
    def _add_times(found: list[Anomaly], now: datetime) -> None:
        for anomaly in found:
            anomaly.first_seen = anomaly.first_seen or now - timedelta(days=1)
            anomaly.last_seen = min(anomaly.last_seen or now, now)

    def _store(self, found: list[Anomaly], now: datetime) -> None:
        version = time.time_ns()
        rows = [
            [a.id, a.kind, a.entity, a.model, a.feature, a.day, a.observed, a.expected, a.spread,
             a.score, a.confidence, a.explanation, a.query, a.mitre, a.first_seen, a.last_seen,
             now, version]
            for a in found
        ]  # fmt: skip
        if rows:
            self.db.insert(f"{self.db.analytics}.anomalies", rows, _COLUMNS)
        risks = [
            [kind, entity, now.date(), score, json.dumps(reasons), now, version]
            for (kind, entity), score, reasons in self._risks(found)
        ]
        if risks:
            self.db.insert(
                f"{self.db.analytics}.entity_risk", risks,
                ["kind", "entity", "day", "score", "reasons", "updated_at", "version"],
            )  # fmt: skip

    @staticmethod
    def _risks(found: list[Anomaly]) -> list[tuple[tuple[str, str], int, list[str]]]:
        groups: dict[tuple[str, str], list[Anomaly]] = defaultdict(list)
        for anomaly in found:
            groups[(anomaly.kind, anomaly.entity)].append(anomaly)
        return [(key, *combine(group)) for key, group in groups.items()]

    def _raise(self, found: list[Anomaly], now: datetime) -> list[Alert]:
        """An alert per entity and day, when the findings together are strong enough."""
        created = []
        for (kind, entity), score, reasons in self._risks(found):
            if score < self.settings.behavior_alert_score:
                continue
            key = f"{kind}:{entity}:{now.date()}"
            if self.alerts.for_group(RULE_ID, key, now - timedelta(days=2)):
                continue
            group = [a for a in found if (a.kind, a.entity) == (kind, entity)]
            alert = Alert(
                id=uuid4(), rule_id=RULE_ID, rule_name="Unusual behavior",
                title=f"Unusual behavior of {kind} {entity}", severity="medium", status="new",
                description=" ".join(a.explanation for a in group[:5]), group_key=key,
                mitre=list(dict.fromkeys(m for a in group for m in a.mitre))[:10],
                first_seen=min(a.first_seen or now for a in group),
                last_seen=max(a.last_seen or now for a in group), event_count=len(group),
                entities={_FIELD[kind]: [entity]}, created_at=now, updated_at=now,
                evidence=[
                    Evidence(label=a.feature, query=a.query, start=a.first_seen or now,
                             end=a.last_seen or now, count=int(max(1, a.observed))
                             if a.feature in FEATURES and a.feature != "bytes_out" else 1)
                    for a in group[:5]
                ],
                confidence=max(a.confidence for a in group), risk_score=round(45 + score * 0.3),
                risk_reasons=reasons,
                **{f: entity for f in ("user", "host", "src_ip") if f == _FIELD[kind]},
            )  # fmt: skip
            self.alerts.write(alert)
            self.alerts.add_activity(alert.id, "created", "behavior analytics", "\n".join(reasons))
            created.append(alert)
        return created

    # --- reading ---

    def entities(self, kind: str = "", days: int = 7, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT r.kind AS kind, r.entity AS entity, argMax(r.score, r.day) AS score, "
            "argMax(r.reasons, r.day) AS reasons, max(r.day) AS day, "
            "groupArray((toString(r.day), r.score)) AS history "
            f"FROM {self.db.analytics}.entity_risk AS r FINAL "
            "WHERE r.day >= today() - {days:UInt16} "
            "AND ({kind:String} = '' OR r.kind = {kind:String}) "
            "GROUP BY kind, entity ORDER BY score DESC, entity LIMIT {limit:UInt32}",
            {"kind": kind, "days": days, "limit": limit},
        ).dicts()
        for row in rows:
            row["reasons"] = json.loads(row["reasons"])
            row["history"] = sorted(row["history"])
        return rows

    def risk(self, kind: str, entity: str) -> int:
        rows = self.db.query(
            f"SELECT argMax(score, day) FROM {self.db.analytics}.entity_risk FINAL "
            "WHERE kind = {kind:String} AND entity = {entity:String} AND day >= today() - 2",
            {"kind": kind, "entity": entity},
        ).rows
        return int(rows[0][0]) if rows else 0

    def anomalies(
        self, kind: str = "", entity: str = "", days: int = 7, limit: int = 200
    ) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, kind, entity, model, feature, day, observed, expected, spread, score, "
            "confidence, explanation, evidence AS query, mitre, first_seen, last_seen "
            f"FROM {self.db.analytics}.anomalies FINAL WHERE day >= today() - {{days:UInt16}} "
            "AND ({kind:String} = '' OR kind = {kind:String}) "
            "AND ({entity:String} = '' OR entity = {entity:String}) "
            "ORDER BY day DESC, score * confidence DESC LIMIT {limit:UInt32}",
            {"kind": kind, "entity": entity, "days": days, "limit": limit},
        ).dicts()

    def profile(self, kind: str, entity: str, days: int = 30) -> dict[str, Any]:
        """The numbers of one entity for each day, so that people can judge a finding."""
        rows = self.db.query(
            "SELECT toDate(h.hour) AS day, sum(h.events) AS events, sum(h.logons) AS logons, "
            "sum(h.logon_failures) AS logon_failures, sum(h.admin_actions) AS admin_actions, "
            "sum(h.denied) AS denied, sum(h.bytes_out) AS bytes_out, uniqMerge(h.peers) AS peers, "
            "uniqMerge(h.ports) AS ports, uniqMerge(h.processes) AS processes "
            f"FROM {self.db.analytics}.entity_hourly AS h WHERE h.kind = {{kind:String}} "
            "AND h.entity = {entity:String} AND h.hour >= now() - toIntervalDay({days:UInt16}) "
            "GROUP BY day ORDER BY day",
            {"kind": kind, "entity": entity, "days": days},
        ).dicts()
        return {"kind": kind, "entity": entity, "days": rows,
                "findings": self.anomalies(kind, entity, days)}  # fmt: skip
