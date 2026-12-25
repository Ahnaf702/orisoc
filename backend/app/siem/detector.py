"""Detection service: rules, source checks, OpenCTI sync, enrichment and notifications.

Usage: python -m app.siem.detector           run the service
       python -m app.siem.detector --once    evaluate everything once and exit
       python -m app.siem.detector --check   exit with 0 when it is healthy

Run one instance. Two would evaluate the same period and raise some alerts twice.
"""

import json
import logging
import signal
import sys
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.errors import AppError
from app.core.logging import configure_logging
from app.siem.alerts import Alert, AlertService
from app.siem.engine import Engine
from app.siem.intel import IntelError, IntelService
from app.siem.schema import SEVERITIES

logger = logging.getLogger("detector")

HEALTH_FILE = Path("/tmp/detector.ok")  # noqa: S108  # private to the container


def enrich(alert: Alert, intel: IntelService, alerts: AlertService, actor: str) -> int:
    """Look up the values of an alert and add the answers to its history."""
    results, errors = [], []
    for value in intel.for_entities(alert.entities):
        found, problems = intel.lookup(value)
        results += found
        errors += problems
    bad = [r for r in results if r.verdict in ("malicious", "suspicious")]
    text = (
        f"{len(bad)} of {len(results)} answers are bad: "
        + "; ".join(f"{r.value} is {r.verdict} ({r.provider})" for r in bad[:5])
        if bad
        else f"{len(results)} answers, none of them bad."
        if results
        else "No threat intelligence was found for this alert."
    )
    alerts.add_activity(
        alert.id, "enrichment", actor, text,
        {"results": [r.model_dump(mode="json") for r in results],
         "errors": list(dict.fromkeys(errors))},
    )  # fmt: skip
    return len(results)


class Notifier:
    """Posts new alerts as JSON to one address that the administrator chose."""

    def __init__(
        self, settings: IntelSettings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.url = settings.alert_webhook_url.get_secret_value()
        self.lowest = SEVERITIES.index(settings.alert_webhook_min_severity)
        self.public_url = settings.public_url.rstrip("/")
        self._client = httpx.Client(timeout=10, transport=transport, follow_redirects=False)

    def send(self, alert: Alert) -> bool:
        if not self.url or SEVERITIES.index(alert.severity) < self.lowest:
            return False
        link = f"{self.public_url}/alerts/{alert.id}"
        body = {
            "text": f"[{alert.severity}] {alert.title} {link}",
            "alert": {
                "id": str(alert.id), "title": alert.title, "severity": alert.severity,
                "rule": alert.rule_name, "first_seen": alert.first_seen.isoformat(),
                "last_seen": alert.last_seen.isoformat(), "event_count": alert.event_count,
                "mitre": alert.mitre, "link": link,
            },
        }  # fmt: skip
        for attempt in range(3):
            try:
                response = self._client.post(self.url, json=body)
                if response.status_code < 300:
                    return True
                problem = f"HTTP {response.status_code}"
            except httpx.HTTPError as exc:
                problem = type(exc).__name__
            time.sleep(attempt)
        # The address can hold a secret, so it is not logged.
        logger.error("webhook_failed", extra={"alert": str(alert.id), "problem": problem})
        return False


class Detector:
    def __init__(self, settings: IntelSettings, db: Database | None = None) -> None:
        self.settings = settings
        self.db = db or Database(settings)
        self.engine = Engine(self.db, settings)
        self.intel = IntelService(self.db, settings)
        self.notifier = Notifier(settings)
        self.stop = threading.Event()

    def tick(self) -> list[Alert]:
        created = self.engine.run_all()
        created += self.engine.check_silent_sources()
        for alert in created:
            self.notifier.send(alert)
            if self.settings.intel_auto_enrich and alert.severity in ("high", "critical"):
                enrich(alert, self.intel, self.engine.alerts, "automatic")
        return created

    def _heartbeat(self, seconds: float, created: int) -> None:
        stats = {"run_seconds": round(seconds, 2), "alerts": created}
        self.db.insert(
            f"{self.db.app}.service_heartbeats",
            [["detector", "detector-1", datetime.now(UTC), json.dumps(stats)]],
            ["service", "instance", "ts", "stats"],
        )

    def run(self) -> None:
        self._start(self._sync_loop)
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                self.engine.rules.ensure_builtin()
                created = self.tick()
                self._heartbeat(time.monotonic() - started, len(created))
                HEALTH_FILE.touch()
            except AppError as exc:
                logger.error("run_failed", extra={"code": exc.code})
            except Exception:
                logger.exception("run_failed")
            elapsed = time.monotonic() - started
            self.stop.wait(max(1.0, self.settings.detection_interval_seconds - elapsed))

    def _start(self, target: Callable[[], None]) -> None:
        threading.Thread(target=target, daemon=True).start()

    def _sync_loop(self) -> None:
        if self.intel.opencti() is None:
            return
        while not self.stop.is_set():
            try:
                self.intel.sync_opencti()
            except (IntelError, AppError) as exc:
                logger.error("opencti_sync_failed", extra={"error": str(exc)})
            except Exception:
                logger.exception("opencti_sync_failed")
            self.stop.wait(self.settings.opencti_sync_minutes * 60)


def main(argv: list[str]) -> int:
    settings = IntelSettings()
    if "--check" in argv:
        limit = settings.detection_interval_seconds * 3 + 60
        fresh = HEALTH_FILE.exists() and time.time() - HEALTH_FILE.stat().st_mtime < limit
        return 0 if fresh else 1
    configure_logging(settings.log_level)
    detector = Detector(settings)
    if "--once" in argv:
        detector.engine.rules.ensure_builtin()
        logger.info("run_done", extra={"alerts": len(detector.tick())})
        return 0
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: detector.stop.set())
    logger.info("started", extra={"interval": settings.detection_interval_seconds})
    detector.run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
