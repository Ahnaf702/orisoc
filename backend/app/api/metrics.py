"""Figures for Prometheus at /metrics.

nginx does not forward this path, so only the container network can read it.
"""

import threading
import time
from collections import Counter as Counter_
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector

from app.core.errors import AppError
from app.core.tenants import DEFAULT
from app.siem.pipeline import CHECK_TYPE
from app.siem.posture import failing_rules

if TYPE_CHECKING:
    from app.api.deps import Platform, Services

CACHE_SECONDS = 15


class PlatformCollector(Collector):
    """Reads the databases when Prometheus asks, at most every 15 seconds."""

    def __init__(self, platform: "Platform") -> None:
        self.platform = platform
        self._lock = threading.Lock()
        self._read_at = 0.0
        self._families: list[Metric] = []

    def describe(self) -> Iterable[Metric]:
        return []

    def collect(self) -> Iterator[Metric]:
        with self._lock:
            if time.monotonic() - self._read_at > CACHE_SECONDS:
                self._families = list(self._read())
                self._read_at = time.monotonic()
            yield from self._families

    def _read(self) -> Iterator[Metric]:
        ok = GaugeMetricFamily("orisoc_databases_up", "1 when both databases answer")
        try:
            yield from self._platform()
            yield from self._tenants()
            ok.add_metric([], 1)
        except AppError:
            ok.add_metric([], 0)
        yield ok

    def _platform(self) -> Iterator[Metric]:
        first = self.platform.services("default")
        up = GaugeMetricFamily("orisoc_service_up", "1 when a service reports in time",
                               labels=["service", "instance"])  # fmt: skip
        figures = GaugeMetricFamily("orisoc_service_figure", "Reported by the service itself",
                                    labels=["service", "instance", "figure"])  # fmt: skip
        for state in first.soc.services():
            up.add_metric([state.service, state.instance], float(state.is_healthy))
            for name, value in state.stats.items():
                if isinstance(value, int | float):
                    figures.add_metric([state.service, state.instance, name], float(value))
        yield up
        yield figures
        disk = GaugeMetricFamily("orisoc_clickhouse_disk_bytes", "Space on disks of ClickHouse",
                                 labels=["disk", "kind"])  # fmt: skip
        for name, free, total in first.db.query(
            "SELECT name, free_space, total_space FROM system.disks", account="rw"
        ).rows:
            disk.add_metric([name, "free"], float(free))
            disk.add_metric([name, "total"], float(total))
        yield disk

    def _tenants(self) -> Iterator[Metric]:
        def gauge(name: str, text: str, *labels: str) -> GaugeMetricFamily:
            return GaugeMetricFamily(f"orisoc_{name}", text, labels=["tenant", *labels])

        events = gauge("events_last_5_minutes", "Security events stored in the last 5 minutes")
        delay = gauge("event_delay_seconds", "Median time between an event and its arrival")
        alerts = gauge("open_alerts", "Alerts that are not closed", "severity")
        cases = gauge("open_cases", "Cases that are not closed", "severity")
        actions = gauge("response_actions_waiting", "Response actions that wait for an approval")
        inputs = gauge("inputs_failing", "Inputs that report an error")
        rules = gauge("rules_failing", "Detection rules that report an error")
        waiting = gauge("messages_waiting", "Messages that no receiver has accepted yet")
        oldest = gauge("message_waiting_seconds", "Age of the oldest message that waits")
        failed = gauge("messages_failed", "Messages of the last day that were given up")
        problems = gauge("source_problems", "Problems of log sources that are open", "kind")
        check = GaugeMetricFamily(
            "orisoc_check_age_seconds",
            "Time since a test event last came through collector, storage, rule and message",
        )
        for tenant in self.platform.tenants.by_slug().values():
            if tenant.status != "active":
                continue
            services, slug = self.platform.services(tenant.slug), tenant.slug
            count, seconds = _recent(services)
            events.add_metric([slug], count)
            delay.add_metric([slug], seconds)
            for severity, number in open_alerts(services).items():
                alerts.add_metric([slug, severity], number)
            for severity, number in services.cases.open_by_severity().items():
                cases.add_metric([slug, severity], number)
            row = services.pg.one(
                "SELECT "
                "(SELECT count(*) FROM response_actions WHERE status = 'waiting') AS waiting, "
                "(SELECT count(*) FROM inputs WHERE is_enabled AND error <> '') AS failing"
            ) or {"waiting": 0, "failing": 0}  # fmt: skip
            actions.add_metric([slug], row["waiting"])
            inputs.add_metric([slug], row["failing"])
            rules.add_metric([slug], failing_rules(services.alerts))
            figures = services.delivery.figures()
            waiting.add_metric([slug], figures.get("waiting", 0))
            oldest.add_metric([slug], figures.get("oldest", 0))
            failed.add_metric([slug], figures.get("failed", 0))
            found = Counter_(p.kind for p in services.quality.open())
            for kind in ("silent", "field", "unparsed", "volume"):
                problems.add_metric([slug, kind], found.get(kind, 0))
            if slug == DEFAULT and (age := services.canary.age()) is not None:
                check.add_metric([], age)
        yield from (events, delay, alerts, cases, actions, inputs, rules)
        yield from (waiting, oldest, failed, problems, check)


def _recent(services: "Services") -> tuple[float, float]:
    row = services.db.query(
        "SELECT count(), "
        "quantile(0.5)(greatest(0, dateDiff('second', e.timestamp, e.received_at))) "
        f"FROM {services.db.analytics}.security_events AS e "
        "WHERE e.received_at > now() - INTERVAL 5 MINUTE "
        f"AND e.source_type != '{CHECK_TYPE}' AND e.timestamp > now() - INTERVAL 2 DAY",
        account="ro",
    ).rows[0]  # fmt: skip
    return float(row[0]), float(row[1]) if row[0] else 0.0


def open_alerts(services: "Services") -> dict[str, int]:
    rows = services.db.query(
        f"SELECT toString(a.severity), count() FROM {services.db.analytics}.alerts AS a "
        "WHERE a.status IN ('new', 'investigating') GROUP BY 1"
    ).rows
    return {str(s): int(n) for s, n in rows}


class Metrics:
    """One set for each application, so that tests can create several."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests = Counter("orisoc_http_requests", "Requests to the API",
                                ["method", "route", "status"], registry=self.registry)  # fmt: skip
        self.duration = Histogram(
            "orisoc_http_request_seconds", "Time to answer a request", ["route"],
            buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 15, 60), registry=self.registry,
        )  # fmt: skip

    def seen(self, method: str, scope: Any, status: int, seconds: float) -> None:
        # The pattern of the path. The path itself would make a new series for every alert.
        route = getattr(scope.get("route"), "path", "unknown")
        self.requests.labels(method, route, str(status)).inc()
        self.duration.labels(route).observe(seconds)

    def watch(self, platform: "Platform") -> None:
        self.registry.register(PlatformCollector(platform))

    def text(self) -> bytes:
        return generate_latest(self.registry)
