"""Detection service: rules, behavior analytics, indicator sync, reports and notifications, for
every tenant.

Usage: python -m app.siem.detector           run the service
       python -m app.siem.detector --once    evaluate everything once and exit
       python -m app.siem.detector --check   exit with 0 when it is healthy

Several can run. One of them works, and another takes over when it stops.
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
from typing import Any

import psycopg

from app.ai.gateway import clean_up
from app.compliance.setup import build_compliance
from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.errors import AppError, DatabaseUnavailableError
from app.core.logging import configure_logging
from app.core.postgres import Postgres, connect, open_pool
from app.core.tenants import DEFAULT, TenantService, scoped
from app.reporting.setup import scheduler
from app.services.access import AccessService
from app.services.credentials import CredentialService
from app.services.jobs import JobService
from app.services.signing import SigningService
from app.services.users import people_of
from app.siem.alerts import Alert, AlertService
from app.siem.assets import AssetService
from app.siem.behavior import BehaviorService
from app.siem.canary import Canary
from app.siem.cases import CaseService
from app.siem.chains import ChainService
from app.siem.completeness import CompletenessService
from app.siem.delivery import DeliveryService
from app.siem.desks import DeskService
from app.siem.drift import DriftService
from app.siem.engine import Engine
from app.siem.health import HealthService
from app.siem.holds import HoldService
from app.siem.intel import IntelError, IntelService
from app.siem.lists import ListService
from app.siem.logs import LogSearchService
from app.siem.notify import Notifier
from app.siem.playbooks import PlaybookService
from app.siem.proposals import ProposalService
from app.siem.quality import QualityService
from app.siem.reports import ReportService
from app.siem.response import ResponseService
from app.siem.retro import match_history
from app.siem.self_watch import watch
from app.siem.service_levels import ServiceLevelService
from app.siem.sources import SourceService
from app.siem.travel import TravelService
from app.siem.usage import UsageService
from app.siem.vulnerabilities import VulnerabilityService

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


class Worker:
    """The work for one tenant."""

    def __init__(self, settings: IntelSettings, db: Database, pg: Postgres) -> None:
        self.settings = settings
        self.db = db
        self.pg = pg
        self.assets = AssetService(pg, db)
        self.behavior = BehaviorService(db, settings)
        self.engine = Engine(db, settings, assets=self.assets, behavior=self.behavior)
        self.chains = ChainService(pg, self.engine.alerts)
        self.intel = IntelService(db, settings)
        self.reports = ReportService(pg, db, settings)
        self.delivery = DeliveryService(pg, settings)
        self.quality = QualityService(pg, db, self.delivery)
        self.canary = Canary(pg, db, settings, self.delivery)
        self.service_levels = ServiceLevelService(pg, self.delivery)
        self.vulnerabilities = VulnerabilityService(pg, settings)
        self.lists = ListService(pg, db)
        self.travel = TravelService(pg, db, self.engine.alerts)
        self.completeness = CompletenessService(pg, db, self.delivery)
        cases = CaseService(pg, self.engine.alerts, LogSearchService(db))
        response = ResponseService(
            pg, settings, escalate=cases.escalate, notify=Notifier(settings).message
        )
        # Only the API makes and checks addresses for reports, so no secret is needed here.
        self.playbooks = PlaybookService(pg, response, cases, "")
        self.desks = DeskService(pg, cases, CredentialService(pg, settings.credentials_key),
                                 settings.public_url)  # fmt: skip
        self.usage = UsageService(pg, db)
        self.access = AccessService(pg)
        self.drift = DriftService(pg, db, settings, self.delivery)
        self._usage_at = 0.0
        self.holds = HoldService(pg, db, LogSearchService(db))
        self._cve_at = self._complete_at = self._holds_at = 0.0
        credentials = CredentialService(pg, settings.credentials_key)
        governed = build_compliance(
            pg, db, sources=SourceService(db, pg.tenant), quality=self.quality, health=HealthService(pg, db, settings, self.quality),
            service_levels=self.service_levels, response=response, drift=self.drift,
            usage=self.usage, people=lambda: people_of(db, pg.tenant), signing=SigningService(pg, credentials),
            credentials=credentials, delivery=self.delivery,
        )  # fmt: skip
        self.compliance, self.duties, self.seal = (
            governed.compliance,
            governed.duties,
            governed.seal,
        )
        self.report_schedules = scheduler(settings, pg, db)
        self.proposals = ProposalService(pg, db, self.engine, self.engine.alerts)
        self._trial_at = self._quality_at = self._hourly_at = self._sync_at = self._retro_at = (
            self._clean_at
        ) = 0.0

    def tick(self) -> list[Alert]:
        """Rules and source checks, every minute."""
        self.engine.rules.ensure_builtin()
        created = self.engine.run_all()
        created += self.engine.check_silent_sources()
        created += self.chains.build()
        self._follow_up(created)
        return created

    def tick_urgent(self) -> list[Alert]:
        """Rules that cannot wait for the next minute."""
        created = self.engine.run_urgent()
        self._follow_up(created)
        return created

    def _follow_up(self, created: list[Alert]) -> None:
        if created:
            codes = {r.id: r.code for r in self.engine.rules.all() if r.code}
            self._try("lists", lambda: self.lists.follow(created, codes))
            self._try("playbooks", lambda: self.playbooks.on_alerts(created, codes))
        self.delivery.alerts(created)
        for alert in created:
            if self.settings.intel_auto_enrich and alert.severity in ("high", "critical"):
                enrich(alert, self.intel, self.engine.alerts, "automatic")

    def background(self) -> None:
        """Slower work. A failure in one part does not stop the others."""
        now = time.monotonic()
        if self.intel.opencti() and self._due(
            self._sync_at, now, self.settings.opencti_sync_minutes
        ):
            self._sync_at = now
            self._try("opencti_sync", self.intel.sync_opencti)
        if self._due(self._hourly_at, now, self.settings.behavior_interval_minutes):
            self._hourly_at = now
            self._try("rule_tuning", self.proposals.suggest)
            self._try("vulnerabilities", self.vulnerabilities.match)
            self._try("asset_discovery", self.assets.discover)
            self._try("behavior", lambda: self._follow_up(self.behavior.analyze()))
        if self._due(self._retro_at, now, 5):
            self._retro_at = now
            self._try("retro_match", lambda: self._follow_up(match_history(self.db)))
        self._try("reports", self.reports.run_due)
        self._try("report_schedules", self.report_schedules.run_due)
        s = self.settings
        if (
            self.pg.tenant == DEFAULT
            and (s.cve_feed_url or s.exploited_feed_url)
            and self._due(self._cve_at, now, s.cve_feed_hours * 60)
        ):  # the lists are the same for every tenant
            self._cve_at = now
            self._try("vulnerability_lists", self.vulnerabilities.refresh)
        self._try("escalation", self._escalate)
        self._try("old_jobs", JobService(self.pg).clean)
        self._try("playbook_starts", self.playbooks.on_time)
        self._try("playbook_steps", self.playbooks.tick)
        self._try("audit_checkpoint", self.seal.make)
        self._try("audit_copy", self.seal.send)
        self._try("controls", self.compliance.tick)
        self._try("duties", self.duties.follow)
        self._try("service_desks", self.desks.sync)
        self._try("late_cases", self.service_levels.tell_overdue)
        self._try("self_watch", lambda: self._follow_up(watch(self.db, self.engine.alerts)))
        if self._due(self._trial_at, now, 5):
            self._trial_at = now
            self._try("rule_trials", self.proposals.run_trials)
        is_due = self._due(self._quality_at, now, 10)
        self._quality_at = now if is_due else self._quality_at
        self._try("impossible_travel", lambda: self._follow_up(self.travel.check()))
        if self._due(self._complete_at, now, 5):
            self._complete_at = now
            self._try("completeness", self.completeness.check)
        if self._due(self._usage_at, now, 60):
            self._usage_at = now
            self._try("usage", self.usage.follow)
            self._try("drift", self.drift.watch)
            self._try("rights", self.access.expire)
        if self._due(self._holds_at, now, 30):
            self._holds_at = now
            self._try("legal_holds", self.holds.follow)
        self._try("source_quality", lambda: self.quality.check(fields=is_due))
        if self.canary.is_on and self.pg.tenant == DEFAULT:
            self._try("check", self.canary.tick)
        if self._due(self._clean_at, now, 60):
            self._clean_at = now
            self._try("assistant_records", lambda: clean_up(self.pg))
            self._try("old_messages", self.delivery.clean_up)

    def send_messages(self) -> None:
        self._try("messages", self.delivery.send_due)

    def _escalate(self) -> None:
        if any(r.after_minutes for r in self.delivery.routes()):
            self.delivery.escalate(self.engine.alerts.untouched())

    @staticmethod
    def _due(last: float, now: float, minutes: int) -> bool:
        return not last or now - last >= minutes * 60

    def _try(self, what: str, work: Callable[[], object]) -> None:
        started = time.monotonic()
        try:
            work()
        except (IntelError, AppError) as exc:
            logger.error(f"{what}_failed", extra={"error": str(exc), "tenant": self.db.app})
        except Exception:
            logger.exception(f"{what}_failed", extra={"tenant": self.db.app})
        else:
            seconds = time.monotonic() - started
            if seconds > 5:
                logger.info("slow_task", extra={"task": what, "seconds": round(seconds, 1)})


class Detector:
    """One worker per tenant. Of several running detectors, the one that holds the lock works."""

    LOCK = 7202

    def __init__(self, settings: IntelSettings) -> None:
        self.settings = settings
        self.control = Database(settings)
        self.pool = open_pool(settings, size=5)
        self.registry = TenantService(self.control)
        self.workers: dict[str, Worker] = {}
        self.stop = threading.Event()
        self._leader: psycopg.Connection[Any] | None = None

    def refresh(self) -> list[Worker]:
        active = {t.slug for t in self.registry.active()}
        for slug in active - self.workers.keys():
            own = scoped(self.settings, slug)
            self.workers[slug] = Worker(own, Database(own), Postgres(self.pool, slug))
        for slug in self.workers.keys() - active:
            self.workers.pop(slug).db.close()
        return list(self.workers.values())

    def is_leader(self) -> bool:
        """PostgreSQL gives the lock back when this process or its connection ends, so a second
        detector on another server takes over by itself."""
        try:
            if self._leader is None or self._leader.closed:
                self._leader = connect(self.settings)
                row = self._leader.execute(
                    "SELECT pg_try_advisory_lock(%s)", [self.LOCK]
                ).fetchone()
                if not (row and row[0]):
                    self._leader.close()
                    self._leader = None
                    return False
            self._leader.execute("SELECT 1")
            return True
        except psycopg.Error:
            self._leader = None
            raise DatabaseUnavailableError("PostgreSQL is not reachable.") from None

    def _heartbeat(self, seconds: float, created: int) -> None:
        stats = {"run_seconds": round(seconds, 2), "alerts": created, "tenants": len(self.workers)}
        self.control.insert(
            f"{self.control.app}.service_heartbeats",
            [["detector", self.settings.instance_name or "detector-1", datetime.now(UTC),
              json.dumps(stats)]],
            ["service", "instance", "ts", "stats"],
        )  # fmt: skip

    def run(self) -> None:
        threading.Thread(target=self._background, daemon=True).start()
        threading.Thread(target=self._messages, daemon=True).start()
        threading.Thread(target=self._urgent, daemon=True).start()
        while not self.stop.is_set():
            started, created = time.monotonic(), 0
            try:
                if self.is_leader():
                    for worker in self.refresh():
                        created += self._run_one(worker)
                    self._heartbeat(time.monotonic() - started, created)
                HEALTH_FILE.touch()
            except AppError as exc:
                logger.error("run_failed", extra={"code": exc.code})
            except Exception:
                logger.exception("run_failed")
            elapsed = time.monotonic() - started
            self.stop.wait(max(1.0, self.settings.detection_interval_seconds - elapsed))
        self.close()

    @staticmethod
    def _run_one(worker: Worker, *, urgent: bool = False) -> int:
        """The trouble of one tenant is not the trouble of the next."""
        try:
            return len(worker.tick_urgent() if urgent else worker.tick())
        except AppError as exc:
            logger.error("tenant_failed", extra={"tenant": worker.db.app, "code": exc.code})
        except Exception:
            logger.exception("tenant_failed", extra={"tenant": worker.db.app})
        return 0

    def _background(self) -> None:
        while not self.stop.wait(20):
            if self._leader is not None:
                for worker in list(self.workers.values()):
                    worker.background()

    def _urgent(self) -> None:
        while not self.stop.wait(self.settings.detection_urgent_seconds):
            if self._leader is not None:
                for worker in list(self.workers.values()):
                    self._run_one(worker, urgent=True)

    def _messages(self) -> None:
        """On its own, so a receiver that does not answer holds up nothing else."""
        while not self.stop.wait(5):
            if self._leader is not None:
                for worker in list(self.workers.values()):
                    worker.send_messages()

    def close(self) -> None:
        if self._leader:
            self._leader.close()
        for worker in self.workers.values():
            worker.db.close()
        self.control.close()
        self.pool.close()


def main(argv: list[str]) -> int:
    settings = IntelSettings()
    if "--check" in argv:
        limit = settings.detection_interval_seconds * 3 + 60
        fresh = HEALTH_FILE.exists() and time.time() - HEALTH_FILE.stat().st_mtime < limit
        return 0 if fresh else 1
    configure_logging(settings.log_level)
    detector = Detector(settings)
    if "--once" in argv:
        for worker in detector.refresh():
            alerts = len(worker.tick())
            worker.background()
            worker.send_messages()
            logger.info("run_done", extra={"tenant": worker.db.app, "alerts": alerts})
        detector.close()
        return 0
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: detector.stop.set())
    logger.info("started", extra={"interval": settings.detection_interval_seconds})
    detector.run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
