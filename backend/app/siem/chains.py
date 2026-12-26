"""Attack chains: alerts that tell one story.

Alerts belong together when they share a user, a computer or an address within a day. A group is a
chain when it goes through several tactics of ATT&CK. The order comes from the alerts themselves:
nothing is guessed, and every stage names its alerts.
"""

import logging
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import Any
from uuid import UUID, uuid4, uuid5

from psycopg.types.json import Json
from pydantic import BaseModel

from app.core.errors import NotFoundError
from app.core.postgres import Postgres
from app.siem.alerts import Alert, AlertService, Evidence
from app.siem.pipeline import NAMESPACE
from app.siem.query import field_query
from app.siem.risk import alert_risk
from app.siem.rulebook import tactics, techniques

logger = logging.getLogger(__name__)

RULE_ID = uuid5(NAMESPACE, "attack chain")
RULE_NAME = "Attack chain"
LOOKBACK = timedelta(hours=48)
GAP = timedelta(hours=24)  # between two alerts of the same value
MIN_TACTICS = 3
# Kinds of values that connect alerts. A process name or a domain is shared by too much.
LINKS = ("user", "target_user", "host", "src_ip", "dst_ip")
# Accounts that every computer has say nothing about who acted.
_EVERYONE = frozenset({
    "system", "root", "administrator", "admin", "local service", "network service",
    "anonymous logon", "guest", "nobody", "daemon", "-", "localsystem",
})  # fmt: skip
MAX_SHARE = 0.4  # a value in more alerts than this connects everything with everything
_POINTS = {"informational": 2, "low": 5, "medium": 12, "high": 22, "critical": 30}


@dataclass
class Group:
    alerts: list[Alert] = field(default_factory=list)
    links: Counter[tuple[str, str]] = field(default_factory=Counter)


class Stage(BaseModel):
    tactic: str
    title: str
    first_seen: datetime
    last_seen: datetime
    techniques: list[str]
    rules: list[str]
    alert_ids: list[UUID]


class Chain(BaseModel):
    id: UUID
    title: str
    status: str
    score: int
    first_seen: datetime
    last_seen: datetime
    alert_ids: list[UUID]
    entities: dict[str, list[str]]
    stages: list[Stage]
    case_id: UUID | None = None
    alert_id: UUID | None = None
    updated_at: datetime | None = None


# --- pure logic ------------------------------------------------------------------------------


def _kind(name: str) -> str:
    """Source and destination are the same kind: what was attacked can attack next."""
    return {"target_user": "user", "src_ip": "address", "dst_ip": "address"}.get(name, name)


def values_of(alert: Alert) -> set[tuple[str, str]]:
    found = set()
    for name in LINKS:
        values = alert.entities.get(name) or [getattr(alert, name, "")]
        # An alert with twenty hosts, such as a scan, would connect all of them.
        if len(values) <= 5:
            found |= {(_kind(name), v) for v in values if v and v.lower() not in _EVERYONE}
    return found


def group_alerts(alerts: Sequence[Alert]) -> list[Group]:
    """Connects alerts that share a value, when they are close enough in time."""
    parent = list(range(len(alerts)))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    by_value: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, alert in enumerate(alerts):
        for value in values_of(alert):
            by_value[value].append(index)
    limit = max(8, len(alerts) * MAX_SHARE)
    used: dict[tuple[str, str], list[int]] = {}
    for value, members in by_value.items():
        if not 2 <= len(members) <= limit:
            continue
        used[value] = members
        members.sort(key=lambda i: alerts[i].first_seen)
        for before, after in pairwise(members):
            if alerts[after].first_seen - alerts[before].last_seen <= GAP:
                parent[root(after)] = root(before)
    groups: dict[int, Group] = defaultdict(Group)
    for index, alert in enumerate(alerts):
        groups[root(index)].alerts.append(alert)
    for value, members in used.items():
        for index in members:
            groups[root(index)].links[value] += 1
    return [g for g in groups.values() if len(g.alerts) > 1]


def stages_of(alerts: Iterable[Alert]) -> list[Stage]:
    """One stage for each tactic, by the time of its first alert. A technique can serve several
    tactics. Then the one that fits the order of an attack best is taken: the earliest tactic that
    is not before the stage that was reached already."""
    order = list(tactics())
    found: dict[str, list[tuple[Alert, str]]] = defaultdict(list)
    reached = 0
    for alert in sorted(alerts, key=lambda a: a.first_seen):
        for technique in alert.mitre:
            if not (known := techniques().get(technique)):
                continue
            positions = sorted(order.index(t) for t in known.tactics if t in order)
            if not positions:
                continue
            fitting = next((p for p in positions if p >= reached), positions[-1])
            reached = max(reached, fitting)
            found[order[fitting]].append((alert, technique))
            break  # the first technique of a rule is its main one
    stages = []
    for tactic, members in found.items():
        chosen = [a for a, _ in members]
        stages.append(Stage(
            tactic=tactic, title=tactics()[tactic],
            first_seen=min(a.first_seen for a in chosen),
            last_seen=max(a.last_seen for a in chosen),
            techniques=list(dict.fromkeys(t for _, t in members)),
            rules=list(dict.fromkeys(a.rule_name for a in chosen)),
            alert_ids=[a.id for a in chosen],
        ))  # fmt: skip
    return sorted(stages, key=lambda s: s.first_seen)


def score_of(alerts: Sequence[Alert], stages: Sequence[Stage]) -> int:
    """Stages count most, then the worst alerts. Many alerts of one kind add little."""
    worst = sorted((_POINTS[a.severity] for a in {a.rule_name: a for a in alerts}.values()),
                   reverse=True)[:3]  # fmt: skip
    return min(100, 12 * len(stages) + sum(worst) // 2)


def describe(group: Group, stages: Sequence[Stage]) -> tuple[str, dict[str, list[str]]]:
    entities: dict[str, list[str]] = defaultdict(list)
    for (kind, value), _ in group.links.most_common(30):
        entities[kind].append(value)
    lead = next(
        (f"{word} {entities[kind][0]}" for kind, word in
         (("host", "computer"), ("user", "user"), ("address", "address")) if entities.get(kind)),
        "several computers",
    )  # fmt: skip
    # Named after how far it got, and not after the alert that happened to be the last.
    order = list(tactics())
    reached = sorted(stages, key=lambda s: order.index(s.tactic))
    title = f"{reached[0].title} to {reached[-1].title.lower()} around {lead}"
    return title, dict(entities)


def is_chain(group: Group, stages: Sequence[Stage]) -> bool:
    return len(stages) >= MIN_TACTICS and len({a.rule_id for a in group.alerts}) >= MIN_TACTICS


# --- service ---------------------------------------------------------------------------------


class ChainService:
    def __init__(self, pg: Postgres, alerts: AlertService) -> None:
        self.pg = pg
        self.alerts = alerts

    def _recent(self, now: datetime) -> list[Alert]:
        return self.alerts._select(
            "last_seen >= {since:DateTime64(3, 'UTC')} AND rule_id != {own:UUID} "
            "AND status != 'false_positive'",
            {"since": now - LOOKBACK, "own": str(RULE_ID)}, "ORDER BY first_seen LIMIT 5000",
        )  # fmt: skip

    def build(self, now: datetime | None = None) -> list[Alert]:
        """Finds chains, updates those that are known, and returns alerts for new ones."""
        now = now or datetime.now(UTC)
        created = []
        for group in group_alerts(self._recent(now)):
            stages = stages_of(group.alerts)
            if is_chain(group, stages) and (alert := self._save(group, stages, now)):
                created.append(alert)
        return created

    def _save(self, group: Group, stages: list[Stage], now: datetime) -> Alert | None:
        title, entities = describe(group, stages)
        ids = [a.id for a in group.alerts]
        values = {
            "title": title, "score": score_of(group.alerts, stages), "alert_ids": ids,
            "first_seen": min(a.first_seen for a in group.alerts),
            "last_seen": max(a.last_seen for a in group.alerts), "entities": Json(entities),
            "stages": Json([s.model_dump(mode="json") for s in stages]),
        }  # fmt: skip
        known = self.pg.all(
            "SELECT id, status, alert_ids, alert_id FROM attack_chains "
            "WHERE alert_ids && %s::uuid[] ORDER BY first_seen", [ids],
        )  # fmt: skip
        if known:
            keep = next((k for k in known if k["status"] == "open"), None)
            if keep is None:
                return None  # somebody looked at it and closed it
            if set(keep["alert_ids"]) != set(ids) or len(known) > 1:
                self.pg.run(
                    "UPDATE attack_chains SET title = %(title)s, score = %(score)s, "
                    "alert_ids = %(alert_ids)s, first_seen = %(first_seen)s, "
                    "last_seen = %(last_seen)s, entities = %(entities)s, stages = %(stages)s, "
                    "updated_at = now() WHERE id = %(id)s", {**values, "id": keep["id"]},
                )  # fmt: skip
                # New alerts can show that two chains are one.
                others = [k["id"] for k in known if k["id"] != keep["id"] and k["status"] == "open"]
                if others:
                    self.pg.run("DELETE FROM attack_chains WHERE id = ANY(%s)", [others])
            return None
        alert = self._alert(uuid4(), title, entities, stages, group, values, now)
        self.pg.run(
            "INSERT INTO attack_chains (id, title, score, first_seen, last_seen, alert_ids, "
            "entities, stages, alert_id) VALUES (%(id)s, %(title)s, %(score)s, %(first_seen)s, "
            "%(last_seen)s, %(alert_ids)s, %(entities)s, %(stages)s, %(alert)s)",
            {**values, "id": uuid4(), "alert": alert.id},
        )  # fmt: skip
        return alert

    def _alert(
        self, alert_id: UUID, title: str, entities: dict[str, list[str]], stages: list[Stage],
        group: Group, values: dict[str, Any], now: datetime,
    ) -> Alert:  # fmt: skip
        severity = "critical" if values["score"] >= 75 else "high"
        risk = alert_risk(severity, 80, threat_score=max(a.threat_score for a in group.alerts))
        text = ", then ".join(f"{s.title.lower()} ({s.rules[0]})" for s in stages)
        named = {
            "user": entities.get("user", []), "host": entities.get("host", []),
            "src_ip": entities.get("address", []),
        }  # fmt: skip
        evidence = [
            Evidence(label=f"Everything about {value}", query=field_query(name, value),
                     start=values["first_seen"], end=values["last_seen"], count=0)
            for name, found in named.items() for value in found[:2]
        ]  # fmt: skip
        alert = Alert(
            id=alert_id, rule_id=RULE_ID, rule_name=RULE_NAME, title=title, severity=severity,
            status="new", description=f"{len(group.alerts)} alerts tell one story: {text}.",
            group_key=str(alert_id),
            mitre=list(dict.fromkeys(t for s in stages for t in s.techniques))[:10],
            first_seen=values["first_seen"], last_seen=values["last_seen"],
            event_count=sum(a.event_count for a in group.alerts), confidence=80,
            entities={k: v for k, v in named.items() if v}, evidence=evidence,
            user=next(iter(named["user"]), ""), host=next(iter(named["host"]), ""),
            src_ip=next(iter(named["src_ip"]), ""),
            threat_score=max(a.threat_score for a in group.alerts), risk_score=risk.score,
            risk_reasons=risk.reasons, created_at=now, updated_at=now,
        )  # fmt: skip
        self.alerts.write(alert)
        self.alerts.add_activity(alert.id, "created", "attack chains", alert.description)
        return alert

    # --- reading ---

    _FIELDS = (
        "id, title, status, score, first_seen, last_seen, alert_ids, entities, stages, "
        "case_id, alert_id, updated_at"
    )

    def all(self, status: str = "", limit: int = 100) -> list[Chain]:
        rows = self.pg.all(
            f"SELECT {self._FIELDS} FROM attack_chains "
            "WHERE %(status)s = '' OR status = %(status)s ORDER BY last_seen DESC LIMIT %(limit)s",
            {"status": status, "limit": limit},
        )
        return [Chain(**row) for row in rows]

    def get(self, chain_id: UUID) -> Chain:
        row = self.pg.one(f"SELECT {self._FIELDS} FROM attack_chains WHERE id = %s", [chain_id])
        if row is None:
            raise NotFoundError("This attack chain does not exist.")
        return Chain(**row)

    def members(self, chain: Chain) -> list[Alert]:
        return self.alerts._select(
            "id IN {ids:Array(UUID)}",
            {"ids": [str(i) for i in chain.alert_ids]},
            "ORDER BY first_seen",
        )

    def of_alert(self, alert_id: UUID) -> Chain | None:
        row = self.pg.one(
            f"SELECT {self._FIELDS} FROM attack_chains WHERE %(id)s = ANY(alert_ids) "
            "OR alert_id = %(id)s ORDER BY updated_at DESC LIMIT 1", {"id": alert_id},
        )  # fmt: skip
        return Chain(**row) if row else None

    def set_status(self, chain_id: UUID, status: str) -> Chain:
        if not self.pg.run(
            "UPDATE attack_chains SET status = %s, updated_at = now() WHERE id = %s",
            [status, chain_id],
        ):
            raise NotFoundError("This attack chain does not exist.")
        return self.get(chain_id)

    def set_case(self, chain_id: UUID, case_id: UUID) -> None:
        self.pg.run("UPDATE attack_chains SET case_id = %s WHERE id = %s", [case_id, chain_id])
