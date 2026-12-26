"""From an event to what became of it, and from a case to others like it."""

from collections import defaultdict
from typing import Any
from uuid import UUID

from pydantic import BaseModel

from app.siem.alerts import Alert, AlertService
from app.siem.cases import Case, CaseService
from app.siem.chains import values_of
from app.siem.matcher import compile_query
from app.siem.query import QueryError


def alerts_of_event(alerts: AlertService, event: dict[str, Any]) -> list[Alert]:
    """The alerts with this event as evidence: it is in their time, and their search finds it."""
    candidates = alerts._select(
        "first_seen <= {at:DateTime64(3, 'UTC')} AND last_seen >= {at:DateTime64(3, 'UTC')}",
        {"at": event["timestamp"]}, "ORDER BY first_seen DESC LIMIT 1000",
    )  # fmt: skip
    found = []
    for alert in candidates:
        for evidence in alert.evidence:
            try:
                if evidence.query and compile_query(evidence.query)(event):
                    found.append(alert)
                    break
            except QueryError:
                continue
    return found


class RelatedCase(BaseModel):
    case: Case
    score: int
    reasons: list[str]


_WEIGHT = {"address": 30, "host": 25, "user": 25}


def related_cases(cases: CaseService, case_id: UUID, limit: int = 10) -> list[RelatedCase]:
    """Other cases with the same people, computers, addresses or techniques."""
    mine = cases.alerts_of(case_id)
    if not mine:
        return []
    values = {v for a in mine for v in values_of(a)}
    methods = {t for a in mine for t in a.mitre}
    indicators = {i for a in mine for i in a.entities.get("threat_indicator", [])}
    members: dict[UUID, set[str]] = defaultdict(set)
    for row in cases.pg.all(
        "SELECT case_id, alert_id FROM case_alerts WHERE case_id <> %s "
        "ORDER BY case_id DESC LIMIT 2000", [case_id],
    ):  # fmt: skip
        members[row["case_id"]].add(str(row["alert_id"]))
    if not members:
        return []
    wanted = sorted({i for ids in members.values() for i in ids})
    known = {
        str(a.id): a
        for a in cases.alerts._select("id IN {ids:Array(UUID)}", {"ids": wanted}, "LIMIT 2000")
    }
    result = []
    for other, ids in members.items():
        theirs = [known[i] for i in ids if i in known]
        common = values & {v for a in theirs for v in values_of(a)}
        bad = indicators & {i for a in theirs for i in a.entities.get("threat_indicator", [])}
        reasons = [f"the same {kind} {value}" for kind, value in sorted(common)[:5]]
        reasons += [f"the same known-bad value {v}" for v in sorted(bad)[:3]]
        if not reasons:
            continue  # equal techniques alone say little
        score = sum(_WEIGHT.get(kind, 20) for kind, _ in common) + 30 * len(bad)
        if same := sorted(methods & {t for a in theirs for t in a.mitre}):
            score += 5 * len(same)
            reasons.append(f"the same techniques {', '.join(same[:5])}")
        result.append(RelatedCase(case=cases.get(other), score=min(100, score), reasons=reasons))
    return sorted(result, key=lambda r: -r.score)[:limit]
