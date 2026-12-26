"""Groups similar events, so that a person reads fifty kinds of events instead of fifty thousand.

1. ClickHouse replaces numbers, addresses and ids in each message, and counts what is left. That
   works on every event of the period, not on a sample.
2. The patterns become TF-IDF vectors, and DBSCAN joins those that say nearly the same. It needs no
   number of clusters beforehand, and leaves out what is like nothing else.
3. Each cluster gets reasons to look at it: it is rare, new, failed, limited to a few computers, or
   touches a known-bad value. The score is the sum of these points, and they are shown.
"""

import re
from collections import defaultdict
from datetime import timedelta
from typing import Any

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.services.semantic import TimeRange
from app.siem.logs import LogSearchService
from app.siem.query import field_query

MAX_PATTERNS = 2000
DISTANCE = 0.35  # cosine; below this two patterns say the same
# Order matters: an address is also made of numbers.
_MASKS = (
    (r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", "<id>"),
    (r"\\b[0-9a-fA-F]{32,64}\\b", "<hash>"),
    (r"\\b\\d{1,3}(\\.\\d{1,3}){3}(:\\d+)?\\b", "<ip>"),
    (r"\\b0x[0-9a-fA-F]+\\b", "<hex>"),
    (r"\\b[0-9a-fA-F]*\\d[0-9a-fA-F]{5,}\\b", "<hex>"),
    (r"\\d+", "<n>"),
)


_WORD = re.compile(r"[A-Za-z_<>]{2,}")


class Cluster(BaseModel):
    title: str
    events: int
    share: float
    patterns: int
    examples: list[str]
    source_types: list[str]
    actions: list[str]
    hosts: list[str]
    host_count: int
    users: list[str]
    user_count: int
    failures: int
    threats: int
    is_new: bool
    is_alone: bool  # like nothing else in this period
    score: int
    reasons: list[str]
    query: str
    first_seen: Any
    last_seen: Any


class ClusterResult(BaseModel):
    clusters: list[Cluster]
    events: int
    patterns: int
    is_complete: bool


class ClusterService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.table = f"{db.analytics}.security_events AS e"

    @staticmethod
    def _pattern() -> str:
        text = "substring(e.message, 1, 300)"
        for expression, word in _MASKS:
            text = f"replaceRegexpAll({text}, '{expression}', '{word}')"
        return text

    def find(self, query: str, period: TimeRange, limit: int = 50) -> ClusterResult:
        where, params = LogSearchService.where(query, period)
        rows = self.db.query(
            f"SELECT {self._pattern()} AS pattern, any(e.source_type) AS source_type, "
            "any(e.action) AS action, count() AS events, topK(5)(e.host) AS hosts, "
            "uniq(e.host) AS host_count, topK(5)(e.user) AS users, uniq(e.user) AS user_count, "
            "countIf(e.outcome = 'failure') AS failures, "
            "countIf(e.threat_indicator != '') AS threats, "
            "any(e.message) AS example, min(e.timestamp) AS first, max(e.timestamp) AS last "
            f"FROM {self.table} WHERE {where} GROUP BY pattern, e.source_type "
            f"ORDER BY events DESC LIMIT {MAX_PATTERNS + 1}",
            params,
        ).dicts()
        if not rows:
            return ClusterResult(clusters=[], events=0, patterns=0, is_complete=True)
        complete = len(rows) <= MAX_PATTERNS
        rows = rows[:MAX_PATTERNS]
        before = self._known_before(query, period, [r["pattern"] for r in rows])
        total = sum(int(r["events"]) for r in rows)
        clusters = [
            self._describe(members, total, before, alone, query)
            for alone, members in self._join(rows)
        ]
        clusters.sort(key=lambda c: (-c.score, c.events))
        return ClusterResult(clusters=clusters[:limit], events=total, patterns=len(rows),
                             is_complete=complete)  # fmt: skip

    def _known_before(self, query: str, period: TimeRange, patterns: list[str]) -> set[str] | None:
        """Patterns that the period before this one also had. None without any events before."""
        length = max(period.end - period.start, timedelta(days=1))
        earlier = TimeRange(start=period.start - length, end=period.start)
        where, params = LogSearchService.where(query, earlier)
        rows = self.db.query(
            f"SELECT {self._pattern()} AS pattern FROM {self.table} WHERE {where} GROUP BY pattern "
            "LIMIT 20000", params,
        ).rows  # fmt: skip
        return {r[0] for r in rows} & set(patterns) if rows else None

    @staticmethod
    def _join(rows: list[dict[str, Any]]) -> list[tuple[bool, list[dict[str, Any]]]]:
        if len(rows) < 3:
            return [(False, [r]) for r in rows]
        from sklearn.cluster import DBSCAN
        from sklearn.feature_extraction.text import TfidfVectorizer

        # The kind of source counts as a word, so that products do not mix.
        texts = [f"src_{r['source_type']} act_{r['action']} {r['pattern']}" for r in rows]
        words = TfidfVectorizer(analyzer=_WORD.findall, sublinear_tf=True)
        vectors = words.fit_transform(texts)
        labels = DBSCAN(eps=DISTANCE, min_samples=2, metric="cosine").fit_predict(vectors)
        groups: dict[int, list[dict[str, Any]]] = defaultdict(list)
        alone = []
        for label, row in zip(labels, rows, strict=True):
            if label == -1:
                alone.append((True, [row]))
            else:
                groups[int(label)].append(row)
        return [(False, g) for g in groups.values()] + alone

    @staticmethod
    def _describe(
        members: list[dict[str, Any]], total: int, before: set[str] | None, alone: bool, query: str
    ) -> Cluster:
        members.sort(key=lambda r: -int(r["events"]))
        top = members[0]
        events = sum(int(r["events"]) for r in members)
        failures, threats = (sum(int(r[k]) for r in members) for k in ("failures", "threats"))
        hosts = list(dict.fromkeys(h for r in members for h in r["hosts"] if h))
        users = list(dict.fromkeys(u for r in members for u in r["users"] if u))
        host_count = max(len(hosts), max(int(r["host_count"]) for r in members))
        is_new = before is not None and not any(r["pattern"] in before for r in members)
        share = events / total
        reasons: list[tuple[int, str]] = []
        if threats:
            reasons.append((40, f"{threats} events touch a known-bad value"))
        if is_new:
            reasons.append((25, "did not happen in the period before"))
        if share < 0.001 or (total >= 100 and events <= 3):
            reasons.append((20, f"rare: {events} of {total:,} events"))
        if failures and failures / events > 0.5 and events >= 5:
            reasons.append((15, f"{round(100 * failures / events)} % failed"))
        if host_count == 1 and events >= 20:
            reasons.append((10, f"only on {hosts[0]}" if hosts else "only on one computer"))
        if alone and len(members) == 1 and total >= 100:
            reasons.append((5, "like nothing else"))
        sources = list(dict.fromkeys(r["source_type"] for r in members))
        actions = list(dict.fromkeys(r["action"] for r in members))
        parts = [query, field_query("source_type", sources[0])] if len(sources) == 1 else [query]
        if len(actions) == 1:
            parts.append(field_query("action", actions[0]))
        words = [w for w in str(top["pattern"]).replace("<", " <").split()
                 if "<" not in w and w.isalpha() and len(w) > 3][:4]  # fmt: skip
        parts += [f'message:"*{" ".join(words[:1])}*"'] if words else []
        return Cluster(
            title=str(top["pattern"])[:200], events=events, share=round(share, 5),
            patterns=len(members), examples=[str(r["example"])[:300] for r in members[:3]],
            source_types=sources[:5], actions=actions[:5], hosts=hosts[:5], host_count=host_count,
            users=users[:5], user_count=max(len(users), max(int(r["user_count"]) for r in members)),
            failures=failures, threats=threats, is_new=is_new, is_alone=alone,
            score=min(100, sum(p for p, _ in reasons)),
            reasons=[f"{p} points: {t}" for p, t in reasons],
            query=" ".join(p for p in parts if p).strip(),
            first_seen=min(r["first"] for r in members), last_seen=max(r["last"] for r in members),
        )  # fmt: skip
