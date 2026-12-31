"""The service that runs all inputs."""

import json
import logging
import signal
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

import httpx
from psycopg.types.json import Json
from pydantic import ValidationError

from app.core.clickhouse import Database
from app.core.config import InputSettings
from app.core.errors import AppError
from app.core.logging import configure_logging
from app.core.postgres import Postgres, open_pool
from app.core.tenants import TenantService, scoped
from app.services.credentials import CredentialService
from app.siem.assets import AssetService
from app.siem.custom import CustomParser
from app.siem.inputs.base import INPUTS, ErrorKind, InputError, Records, Setup
from app.siem.inputs.service import InputService
from app.siem.intel import (
    IndicatorRecord,
    IntelService,
    classify_network,
    classify_value,
    values_in_pattern,
)
from app.siem.pipeline import NAMESPACE, Incoming, Source, content_token, expand
from app.siem.plugins import load_plugins
from app.siem.schema import COLUMNS
from app.siem.sources import PipelineRuntime

logger = logging.getLogger("inputs")
HEALTH_FILE = Path("/tmp/inputs.ok")  # noqa: S108  # private to the container
TEST_SECONDS = 45


def source_of(name: str, settings: Any, runtime: PipelineRuntime) -> Source:
    """How the records of an input are read: with the parser it names, or with its own mapping."""
    parser = settings.parser
    mapping = settings.mapping() if callable(getattr(settings, "mapping", None)) else None
    if mapping is not None:
        parser = "input_mapping"
        runtime.pipeline.private = {parser: CustomParser(settings.source_type, mapping)}
    return Source(name, parser, settings.timezone, settings.retention_days)


def preview(records: Records, source: Source, runtime: PipelineRuntime) -> list[dict[str, Any]]:
    """The first records, as they would be stored."""
    now = datetime.now(UTC)
    items = [Incoming(r, now, source=source) for part in records[:5] for r in expand(part)][:5]
    batch = runtime.pipeline.process(items, UUID(int=0))
    hidden = {"event_id", "received_at", "collector", "source_name", "retention_days"}
    return [
        {k: str(v) if isinstance(v, datetime) else v for k, v in zip(COLUMNS, row, strict=True)
         if k not in hidden and v not in ("", 0, {}, None)}
        for row in batch.rows
    ]  # fmt: skip


class Runner:
    """Runs one input in a thread."""

    def __init__(
        self, row: dict[str, Any], pg: Postgres, runtime: PipelineRuntime, intel: IntelService,
        assets: AssetService, setup: Setup,
    ) -> None:  # fmt: skip
        self.id: UUID = row["id"]
        self.name: str = row["name"]
        self.version = row["updated_at"]
        self.pg = pg
        self.runtime = runtime
        self.intel = intel
        self.assets = assets
        cls = INPUTS[row["kind"]]
        self.settings = cls.Settings.model_validate(row["settings"])
        self.input = cls(self.settings, setup)
        self.source = source_of(self.name, self.settings, runtime)
        self.log = InputService(pg)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name=self.name, daemon=True)

    def step(self) -> bool:
        """One round. True when there is more to fetch at once."""
        started = time.monotonic()
        row = self.pg.one("SELECT position FROM inputs WHERE id = %s", [self.id])
        position = (row or {}).get("position") or {}
        fetched = self.input.fetch(position)
        if fetched.records:
            self._store(fetched.records, position)
        self.pg.run(
            "UPDATE inputs SET position = %(position)s, status = 'active', error = '', "
            "error_kind = '', failures = 0, events = events + %(count)s, last_run = now(), "
            "last_success = now(), duration_ms = %(took)s, "
            "last_data = CASE WHEN %(count)s > 0 THEN now() ELSE last_data END WHERE id = %(id)s",
            {"position": Json(fetched.position), "count": len(fetched.records), "id": self.id,
             "took": int((time.monotonic() - started) * 1000)},
        )  # fmt: skip
        if fetched.refused:
            why = fetched.why or "a required field is missing"
            text = f"{fetched.refused} records were left out: {why}."
            self.log.log(self.name, "data", text)
        if fetched.records:
            self.input.stored()
        return fetched.more

    def _store(self, records: Records, position: dict[str, Any]) -> None:
        delivers = self.input.delivers
        if delivers == "indicators":
            self.intel.store(self._indicators(records))
        elif delivers == "assets":
            text = json.dumps(records, default=str)
            report = self.assets.import_assets(text, self.name, f"input {self.name}")
            if report.errors:
                raise InputError(
                    f"{len(report.errors)} records are wrong. {report.errors[0]}", "data"
                )
        else:
            self.runtime.refresh()
            now = datetime.now(UTC)
            items = [Incoming(r, now, source=self.source) for part in records for r in expand(part)]
            # The same position gives the same id, so a repeated round changes nothing.
            token = f"{self.id}:{json.dumps(position, sort_keys=True)}:{content_token(records)}"
            self.runtime.store(items, uuid5(NAMESPACE, token))

    def _indicators(self, records: Records) -> list[IndicatorRecord]:
        settings: Any = self.settings
        until = datetime.now(UTC) + timedelta(days=settings.valid_days)
        found = []
        for record in records:
            if isinstance(record, str):
                if value := classify_value(record) or classify_network(record):
                    found.append(IndicatorRecord(
                        type=value[0], value=value[1], source=self.name, score=settings.score,
                        valid_until=until))  # fmt: skip
                continue
            if record.get("type") != "indicator" or record.get("pattern_type", "stix") != "stix":
                continue
            expires = _stix_time(record.get("valid_until")) or until
            for kind, text in values_in_pattern(str(record.get("pattern") or "")):
                found.append(IndicatorRecord(
                    type=kind, value=text, source=self.name,
                    score=int(record.get("confidence") or settings.score),
                    description=str(record.get("description") or record.get("name") or "")[:500],
                    labels=[str(x) for x in (record.get("indicator_types") or [])][:20],
                    external_id=str(record.get("id") or ""), valid_until=expires,
                    is_deleted=bool(record.get("revoked")),
                ))  # fmt: skip
        return found

    def _run(self) -> None:
        failures = 0
        while not self.stop.is_set():
            wait: float = self.settings.interval_seconds
            try:
                if self.step():
                    wait = 0
                failures = 0
            except Exception as exc:
                failures += 1
                wait = min(300, 5 * 2**failures)
                if isinstance(exc, InputError) and exc.retry_after:
                    wait = min(3600, exc.retry_after)
                known = isinstance(exc, InputError | AppError)
                text = str(exc) if known else f"Unexpected problem: {type(exc).__name__}"
                logger.log(logging.WARNING if known else logging.ERROR, "input_failed",
                           extra={"input": self.name, "error": text},
                           exc_info=not known)  # fmt: skip
                self._note(text, exc.kind if isinstance(exc, InputError) else "other")
            self.stop.wait(wait)
        self.input.close()

    def _note(self, error: str, kind: ErrorKind) -> None:
        try:
            self.pg.run(
                "UPDATE inputs SET status = 'failed', error = %s, error_kind = %s, "
                "failures = failures + 1, last_run = now() WHERE id = %s",
                [error[:500], kind, self.id],
            )
            self.log.log(self.name, kind, error)
        except AppError:
            logger.warning("input_state_not_saved", extra={"input": self.name})


def _stix_time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


class InputRunners:
    def __init__(self, settings: InputSettings) -> None:
        self.settings = settings
        self.control = Database(settings)
        self.pool = open_pool(settings, size=20)
        self.tenants = TenantService(self.control)
        self.client = httpx.Client(timeout=30, follow_redirects=False)
        self.runners: dict[UUID, Runner] = {}
        self._databases: dict[str, Database] = {}
        self.stop = threading.Event()

    def refresh(self) -> None:
        wanted: dict[UUID, tuple[str, dict[str, Any]]] = {}
        for tenant in self.tenants.active():
            pg = Postgres(self.pool, tenant.slug)
            for row in pg.all("SELECT * FROM inputs WHERE is_enabled"):
                wanted[row["id"]] = (tenant.slug, row)
        for key, runner in list(self.runners.items()):
            if key not in wanted or wanted[key][1]["updated_at"] != runner.version:
                runner.stop.set()
                del self.runners[key]
        for key, (slug, row) in wanted.items():
            if key not in self.runners and row["kind"] in INPUTS:
                self._start(key, slug, row)

    def _setup(self, slug: str, pg: Postgres) -> Setup:
        vault = CredentialService(pg, self.settings.credentials_key)

        def stored(name: str) -> str | None:
            try:
                return vault.value(name)
            except AppError as exc:
                raise InputError(exc.message, "config") from exc

        return Setup(self.settings.secrets_dir, self.settings.import_dir, slug, self.client, stored)

    # --- connection tests ---

    def _test_loop(self) -> None:
        while not self.stop.wait(1.5):
            try:
                for tenant in self.tenants.active():
                    self._test_one(tenant.slug)
            except AppError as exc:
                logger.warning("tests_not_read", extra={"code": exc.code})
            except Exception:
                logger.exception("tests_not_read")

    def _test_one(self, slug: str) -> None:
        pg = Postgres(self.pool, slug)
        row = pg.one(
            "UPDATE input_tests SET status = 'running' WHERE id = (SELECT id FROM input_tests "
            "WHERE status = 'waiting' ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) "
            "RETURNING id, kind, settings"
        )
        if row is None:
            return
        found: dict[str, Any] = {}
        # A server that never answers must not stop other tests.
        worker = threading.Thread(target=self._test, args=(slug, pg, row, found), daemon=True)
        started = time.monotonic()
        worker.start()
        worker.join(TEST_SECONDS)
        if not found:
            found = {"status": "failed", "error_kind": "network",
                     "message": f"No answer within {TEST_SECONDS} seconds."}  # fmt: skip
        result = {**found, "duration_ms": int((time.monotonic() - started) * 1000)}
        pg.run("UPDATE input_tests SET status = %s, result = %s WHERE id = %s",
               [result.pop("status"), Json(result), row["id"]])  # fmt: skip

    def _test(self, slug: str, pg: Postgres, row: dict[str, Any], found: dict[str, Any]) -> None:
        try:
            cls = INPUTS[row["kind"]]
            settings = cls.Settings.model_validate(row["settings"])
            tried = cls(settings, self._setup(slug, pg))
            try:
                fetched = tried.test()
            finally:
                tried.close()
            shown: list[Any] = [str(r)[:300] for r in fetched.records[:5]]
            if cls.delivers == "logs":
                own = scoped(self.settings, slug)
                runtime = PipelineRuntime(self._databases.setdefault(slug, Database(own)), "test")
                runtime.refresh()
                shown = preview(fetched.records, source_of("Test", settings, runtime), runtime)
            count = len(fetched.records)
            found.update(
                status="ok", records=count, refused=fetched.refused, preview=shown,
                message=f"Connected. {count} records were read." if count else
                        "Connected. There is nothing new to read.",
            )  # fmt: skip
        except InputError as exc:
            found.update(status="failed", message=str(exc), error_kind=exc.kind)
        except AppError as exc:
            found.update(status="failed", message=exc.message, error_kind="other")
        except Exception as exc:
            logger.exception("input_test_failed", extra={"kind": row["kind"]})
            found.update(status="failed", message=f"Unexpected problem: {type(exc).__name__}",
                         error_kind="other")  # fmt: skip

    def _tidy(self) -> None:
        for tenant in self.tenants.active():
            pg = Postgres(self.pool, tenant.slug)
            pg.run("DELETE FROM integration_log WHERE ts < now() - interval '30 days'")

    def _start(self, key: UUID, slug: str, row: dict[str, Any]) -> None:
        own = scoped(self.settings, slug)
        db = self._databases.setdefault(slug, Database(own))
        pg = Postgres(self.pool, slug)
        setup = self._setup(slug, pg)
        try:
            runner = Runner(
                row, pg, PipelineRuntime(db, "inputs", retention_days=own.siem_retention_days),
                IntelService(db, own), AssetService(pg, db), setup,
            )  # fmt: skip
        except ValidationError as exc:
            logger.error("input_invalid",
                         extra={"input": row["name"], "errors": exc.error_count()})  # fmt: skip
            return
        self.runners[key] = runner
        runner.thread.start()

    def run(self) -> None:
        threading.Thread(target=self._test_loop, name="tests", daemon=True).start()
        rounds = 0
        while not self.stop.is_set():
            try:
                self.refresh()
                if rounds % 240 == 0:  # about once an hour
                    self._tidy()
                rounds += 1
                stats = {"inputs": len(self.runners)}
                self.control.insert(
                    f"{self.control.app}.service_heartbeats",
                    [["inputs", "inputs-1", datetime.now(UTC), json.dumps(stats)]],
                    ["service", "instance", "ts", "stats"],
                )
                HEALTH_FILE.touch()
            except AppError as exc:
                logger.error("refresh_failed", extra={"code": exc.code})
            except Exception:
                logger.exception("refresh_failed")
            self.stop.wait(15)
        for runner in self.runners.values():
            runner.stop.set()
        for runner in self.runners.values():
            runner.thread.join(10)
        self.pool.close()


def main(argv: list[str]) -> int:
    if "--check" in argv:
        fresh = HEALTH_FILE.exists() and time.time() - HEALTH_FILE.stat().st_mtime < 90
        return 0 if fresh else 1
    settings = InputSettings()
    configure_logging(settings.log_level)
    load_plugins(settings.plugins_dir)
    runners = InputRunners(settings)
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: runners.stop.set())
    logger.info("started", extra={"kinds": len(INPUTS)})
    runners.run()
    return 0
