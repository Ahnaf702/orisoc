"""Figures for the SOC overview and the period report."""

import json
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.services.dashboards import percent_change
from app.services.semantic import TimeRange, bucket_start, buckets, choose_interval
from app.siem.posture import Posture


class Count(BaseModel):
    name: str
    count: int


class Figure(BaseModel):
    value: float
    previous: float
    change_percent: float | None


class CategorySeries(BaseModel):
    interval: str
    buckets: list[datetime]
    series: dict[str, list[int]]


class ServiceState(BaseModel):
    service: str
    instance: str
    last_seen: datetime
    is_healthy: bool
    stats: dict[str, Any]


class SocOverview(BaseModel):
    range: TimeRange
    figures: dict[str, Figure]
    open_alerts: dict[str, int]
    oldest_open_critical: datetime | None
    activity: CategorySeries
    failed_logon_sources: list[Count]
    failed_logon_users: list[Count]
    blocked_sources: list[Count]
    threat_hosts: list[Count]
    techniques: list[Count]
    sources: list[Count]
    events_per_second: float = 0
    attackers: list[Count] = []
    attacker_countries: list[Count] = []
    targets: list[Count] = []
    domains: list[Count] = []
    open_cases: dict[str, int] = {}
    posture: Posture | None = None


class SocReport(BaseModel):
    range: TimeRange
    previous_range: TimeRange
    figures: dict[str, Figure]
    alerts_by_severity: dict[str, int]
    alerts_by_status: dict[str, int]
    alerts_by_rule: list[Count]
    alerts_by_day: list[Count]
    minutes_to_acknowledge: float | None
    minutes_to_close: float | None
    false_positive_percent: float | None
    techniques: list[Count]
    hosts: list[Count]
    users: list[Count]
    sources: list[Count]
    events_by_category: list[Count]


# A sensor blocks a connection, so its record says failure. Everything else is plain counting.
_FIGURES = {
    "events": "sum(h.events)",
    "failed_logons": "sumIf(h.events, h.action = 'logon' AND h.outcome = 'failure')",
    "blocked": "sumIf(h.events, h.action = 'connection_denied')",
    "threats": "sumIf(h.events, h.action = 'threat_detected')",
    "indicator_matches": "sum(h.threats)",
    "unparsed": "sum(h.unparsed)",
}


class SocService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.events = f"{db.analytics}.security_events AS e"
        self.hourly = f"{db.analytics}.security_hourly AS h"
        self.alerts = f"{db.analytics}.alerts AS a"

    @staticmethod
    def _params(time_range: TimeRange) -> dict[str, Any]:
        return {"start": time_range.start, "end": time_range.end}

    def figures(self, current: TimeRange) -> tuple[dict[str, Figure], TimeRange]:
        previous = TimeRange(start=current.start - current.span, end=current.start)
        fields = ", ".join(f"{sql} AS {name}" for name, sql in _FIGURES.items())
        rows = self.db.query(
            f"SELECT h.hour >= {{split:DateTime('UTC')}} AS is_current, {fields} "
            f"FROM {self.hourly} "
            "WHERE h.hour >= {start:DateTime('UTC')} AND h.hour < {end:DateTime('UTC')} "
            "GROUP BY is_current",
            {"start": previous.start, "split": current.start, "end": current.end},
        ).dicts()
        by_period = {bool(r["is_current"]): r for r in rows}
        alerts = self.db.query(
            f"SELECT a.created_at >= {{split:DateTime('UTC')}} AS is_current, count() AS n "
            f"FROM {self.alerts} WHERE a.created_at >= {{start:DateTime('UTC')}} "
            "AND a.created_at < {end:DateTime('UTC')} GROUP BY is_current",
            {"start": previous.start, "split": current.start, "end": current.end},
        ).dicts()
        for row in alerts:
            by_period.setdefault(bool(row["is_current"]), {})["alerts"] = row["n"]

        def figure(name: str) -> Figure:
            now = float(by_period.get(True, {}).get(name, 0))
            before = float(by_period.get(False, {}).get(name, 0))
            return Figure(value=now, previous=before, change_percent=percent_change(now, before))

        return {name: figure(name) for name in (*_FIGURES, "alerts")}, previous

    def _top(
        self, column: str, condition: str, time_range: TimeRange, limit: int = 8
    ) -> list[Count]:
        rows = self.db.query(
            f"SELECT toString(e.{column}) AS name, count() AS n FROM {self.events} "
            "WHERE e.timestamp >= {start:DateTime64(3, 'UTC')} "
            f"AND e.timestamp < {{end:DateTime64(3, 'UTC')}} AND {condition} AND name != '' "
            f"GROUP BY name ORDER BY n DESC, name LIMIT {int(limit)}",
            self._params(time_range),
        ).rows
        return [Count(name=n, count=int(c)) for n, c in rows]

    def _alerts(self, select: str, time_range: TimeRange, tail: str = "") -> list[tuple[Any, ...]]:
        return self.db.query(
            f"SELECT {select} FROM {self.alerts} "
            "WHERE a.created_at >= {start:DateTime64(3, 'UTC')} "
            "AND a.created_at < {end:DateTime64(3, 'UTC')} " + tail,
            self._params(time_range),
        ).rows

    def _techniques(self, time_range: TimeRange) -> list[Count]:
        rows = self._alerts("arrayJoin(a.mitre) AS t, count() AS n", time_range,
                            "GROUP BY t ORDER BY n DESC, t LIMIT 12")  # fmt: skip
        return [Count(name=n, count=int(c)) for n, c in rows]

    def overview(self, time_range: TimeRange) -> SocOverview:
        current = time_range.aligned()
        figures, _previous = self.figures(current)
        open_rows = self.db.query(
            f"SELECT toString(a.severity) AS s, count(), min(a.created_at) FROM {self.alerts} "
            "WHERE a.status IN ('new', 'investigating') GROUP BY s"
        ).rows
        failed = "e.action = 'logon' AND e.outcome = 'failure'"
        return SocOverview(
            range=current, figures=figures, open_alerts={s: int(n) for s, n, _ in open_rows},
            oldest_open_critical=next((t for s, _, t in open_rows if s == "critical"), None),
            activity=self._activity(current),
            failed_logon_sources=self._top("src_ip", failed, current),
            failed_logon_users=self._top("user", failed, current),
            blocked_sources=self._top("src_ip", "e.action = 'connection_denied'", current),
            threat_hosts=self._top("threat_indicator", "e.threat_indicator != ''", current),
            techniques=self._techniques(current), sources=self._sources(current),
            events_per_second=self._events_per_second(),
            attackers=self._entities("src_ip", current), targets=self._entities("host", current),
            attacker_countries=self._top(
                "src_country", f"(e.action = 'connection_denied' OR ({failed}) "
                "OR e.threat_indicator != '')", current),
            domains=self._top("domain", "e.domain != ''", current),
        )  # fmt: skip

    def _events_per_second(self) -> float:
        """Over the last five minutes, by the time of arrival."""
        rows = self.db.query(
            f"SELECT count() / 300 FROM {self.events} WHERE e.received_at > now() - INTERVAL 5 "
            "MINUTE AND e.timestamp > now() - INTERVAL 2 DAY"
        ).rows
        return round(float(rows[0][0]), 1)

    def _entities(self, name: str, time_range: TimeRange) -> list[Count]:
        """The addresses and computers in most alerts, with severe ones first."""
        rows = self.db.query(
            f"SELECT arrayJoin(JSONExtract(a.entities, '{name}', 'Array(String)')) AS v, "
            f"count() AS n, max(toInt8(a.severity)) AS worst "
            f"FROM {self.db.app}.alerts_current AS a "
            "WHERE a.created_at >= {start:DateTime64(3, 'UTC')} "
            "AND a.created_at < {end:DateTime64(3, 'UTC')} "
            "GROUP BY v HAVING v != '' ORDER BY worst DESC, n DESC, v LIMIT 8",
            self._params(time_range), account="rw",
        ).rows  # fmt: skip
        return [Count(name=v, count=int(n)) for v, n, _ in rows]

    def _activity(self, current: TimeRange) -> CategorySeries:
        interval = choose_interval(current, None)
        if interval in ("minute", "five_minutes"):
            interval = "hour"
        rows = self.db.query(
            f"SELECT h.hour, h.category, sum(h.events) FROM {self.hourly} "
            "WHERE h.hour >= toStartOfHour({start:DateTime('UTC')}) "
            "AND h.hour < {end:DateTime('UTC')} "
            "GROUP BY h.hour, h.category",
            self._params(current),
        ).rows
        axis = buckets(current, interval)
        position = {b: i for i, b in enumerate(axis)}
        series: dict[str, list[int]] = {}
        for hour, category, count in rows:
            index = position.get(bucket_start(hour, interval))
            if index is not None:
                series.setdefault(category, [0] * len(axis))[index] += int(count)
        ranked = dict(sorted(series.items(), key=lambda item: -sum(item[1])))
        return CategorySeries(interval=interval, buckets=axis, series=ranked)

    def _sources(self, time_range: TimeRange) -> list[Count]:
        rows = self.db.query(
            f"SELECT h.source_name, sum(h.events) AS n FROM {self.hourly} "
            "WHERE h.hour >= toStartOfHour({start:DateTime('UTC')}) "
            "AND h.hour < {end:DateTime('UTC')} "
            "GROUP BY h.source_name ORDER BY n DESC LIMIT 12",
            self._params(time_range),
        ).rows
        return [Count(name=n, count=int(c)) for n, c in rows]

    def report(self, time_range: TimeRange) -> SocReport:
        current = time_range.aligned()
        figures, previous = self.figures(current)
        averages = self._alerts(
            "avgOrNull(dateDiff('second', a.created_at, a.acknowledged_at)) / 60, "
            "avgOrNull(dateDiff('second', a.created_at, a.closed_at)) / 60, "
            "100 * countIf(a.status = 'false_positive') / "
            "nullIf(countIf(a.status IN ('resolved', 'false_positive')), 0)",
            current,
        )[0]

        def grouped(column: str, limit: int = 10) -> list[Count]:
            tail = f"AND k != '' GROUP BY k ORDER BY n DESC, k LIMIT {limit}"
            rows = self._alerts(f"toString(a.{column}) AS k, count() AS n", current, tail)
            return [Count(name=n, count=int(c)) for n, c in rows]

        days = self._alerts("toString(toDate(a.created_at)) AS d, count()", current,
                            "GROUP BY d ORDER BY d")  # fmt: skip
        categories = self.db.query(
            f"SELECT h.category, sum(h.events) AS n FROM {self.hourly} "
            "WHERE h.hour >= {start:DateTime('UTC')} AND h.hour < {end:DateTime('UTC')} "
            "GROUP BY h.category ORDER BY n DESC",
            self._params(current),
        ).rows
        return SocReport(
            range=current, previous_range=previous, figures=figures,
            alerts_by_severity={c.name: c.count for c in grouped("severity")},
            alerts_by_status={c.name: c.count for c in grouped("status")},
            alerts_by_rule=grouped("rule_name", 20),
            alerts_by_day=[Count(name=d, count=int(n)) for d, n in days],
            minutes_to_acknowledge=_rounded(averages[0]), minutes_to_close=_rounded(averages[1]),
            false_positive_percent=_rounded(averages[2]), techniques=self._techniques(current),
            hosts=grouped("host"), users=grouped("user"), sources=self._sources(current),
            events_by_category=[Count(name=n, count=int(c)) for n, c in categories],
        )  # fmt: skip

    def services(self) -> list[ServiceState]:
        """The latest report of each background service."""
        rows = self.db.query(
            "SELECT service, instance, max(ts) AS last, argMax(stats, ts), "
            "dateDiff('second', last, now64(3)) AS age "
            f"FROM {self.db.app}.service_heartbeats WHERE service != 'retro' "
            "GROUP BY service, instance ORDER BY service",
            account="rw",
        ).rows
        limits = {"collector": 60, "detector": 600, "opencti": 86_400}
        result = []
        for service, instance, last, stats, age in rows:
            loaded = json.loads(stats)
            healthy = int(age) <= limits.get(service, 300) and loaded.get("ok", True)
            result.append(ServiceState(service=service, instance=instance, last_seen=last,
                                       is_healthy=bool(healthy), stats=loaded))  # fmt: skip
        return result


def _rounded(value: Any) -> float | None:
    return None if value is None else round(float(value), 1)
