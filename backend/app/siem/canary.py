"""A harmless test event that takes the way of a real one: collector, parser, storage, rule and
message. When it does not come through, /metrics shows it, so Prometheus notices also when the
messages of OriSOC itself are what is broken.
"""

import logging
import socket
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.postgres import Postgres
from app.siem.delivery import DeliveryService
from app.siem.detections import Rule, Threshold
from app.siem.engine import Evaluator
from app.siem.pipeline import CHECK_TYPE

logger = logging.getLogger("canary")

GIVE_UP = timedelta(minutes=5)
KEEP_DAYS = 30


def line(number: UUID, now: datetime) -> str:
    return (f"<134>1 {now:%Y-%m-%dT%H:%M:%S.%f}Z orisoc-check orisoc-check - - - "
            f"orisoc_check={number.hex}")  # fmt: skip


class Run(BaseModel):
    id: UUID
    sent_at: datetime
    stored_at: datetime | None
    found_at: datetime | None
    told_at: datetime | None
    problem: str


class Canary:
    def __init__(
        self, pg: Postgres, db: Database, settings: IntelSettings, delivery: DeliveryService
    ) -> None:
        self.pg, self.db, self.settings, self.delivery = pg, db, settings, delivery

    @property
    def is_on(self) -> bool:
        return self.settings.canary_minutes > 0

    def start(self, now: datetime | None = None) -> UUID:
        """Sends the event over the network, as any device does."""
        now, number, problem = now or datetime.now(UTC), uuid4(), ""
        host, _, port = self.settings.canary_target.rpartition(":")
        try:
            with socket.create_connection((host, int(port)), timeout=5) as connection:
                connection.sendall(line(number, now).encode() + b"\n")
        except (OSError, ValueError) as exc:
            problem = f"The collector cannot be reached ({type(exc).__name__})."
        self.pg.run("INSERT INTO canary_runs (id, sent_at, problem) VALUES (%s, %s, %s)",
                    [number, now, problem])  # fmt: skip
        return number

    def follow(self, now: datetime | None = None) -> None:
        """Writes down how far the events of the last minutes came."""
        now = now or datetime.now(UTC)
        for run in self._open():
            if not run.stored_at and (stored := self._stored(run)):
                run.stored_at = stored
            if run.stored_at and not run.found_at and self._found(run, now):
                run.found_at = now
                if self.settings.canary_channel:
                    self._tell(run)
            if run.found_at and not run.told_at:
                run.told_at = self._told(run) if self.settings.canary_channel else run.found_at
            if not run.told_at and now - run.sent_at > GIVE_UP:
                run.problem = (
                    "It was not stored." if not run.stored_at
                    else "No rule found it." if not run.found_at
                    else "The message about it was not accepted."
                )  # fmt: skip
                logger.error("check_failed", extra={"problem": run.problem})
            self.pg.run(
                "UPDATE canary_runs SET stored_at = %s, found_at = %s, told_at = %s, problem = %s "
                "WHERE id = %s", [run.stored_at, run.found_at, run.told_at, run.problem, run.id],
            )  # fmt: skip

    def tick(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        self.follow(now)
        last = self.pg.one("SELECT max(sent_at) AS at FROM canary_runs")
        due = timedelta(minutes=self.settings.canary_minutes)
        if not last or last["at"] is None or now - last["at"] >= due:
            self.start(now)
            self.pg.run("DELETE FROM canary_runs WHERE sent_at < now() - make_interval(days => %s)",
                        [KEEP_DAYS])  # fmt: skip

    def _open(self) -> list[Run]:
        rows = self.pg.all(
            "SELECT id, sent_at, stored_at, found_at, told_at, problem FROM canary_runs "
            "WHERE told_at IS NULL AND problem = '' ORDER BY sent_at"
        )
        return [Run(**r) for r in rows]

    def _stored(self, run: Run) -> datetime | None:
        rows = self.db.query(
            f"SELECT min(e.received_at) FROM {self.db.analytics}.security_events AS e "
            "WHERE e.source_type = {t:String} AND e.message = {m:String} "
            "AND e.timestamp > {s:DateTime64(3, 'UTC')} HAVING count() > 0",
            {"t": CHECK_TYPE, "m": f"OriSOC check {run.id.hex}",
             "s": run.sent_at - timedelta(minutes=5)},
        ).rows  # fmt: skip
        return rows[0][0] if rows else None

    def _found(self, run: Run, now: datetime) -> bool:
        """With the code that evaluates every rule. It raises no alert."""
        rule = Rule(
            id=run.id, name="OriSOC check", severity="informational",
            logic=Threshold(type="threshold", threshold=1,
                            query=f"source_type:{CHECK_TYPE} message:*{run.id.hex}"),
        )  # fmt: skip
        since = run.sent_at - timedelta(minutes=1)
        return bool(Evaluator(self.db).evaluate(rule, since, now + timedelta(minutes=1)))

    def _tell(self, run: Run) -> None:
        name = self.settings.canary_channel
        channel = next((c for c in self.delivery.channels() if c.name == name), None)
        if channel:
            self.delivery.queue("platform", f"check:{run.id}", "OriSOC check",
                                "The regular test event came through. Nothing has to be done.",
                                only=channel)  # fmt: skip

    def _told(self, run: Run) -> datetime | None:
        row = self.pg.one("SELECT accepted_at FROM notifications WHERE dedupe = %s",
                          [f"check:{run.id}"])  # fmt: skip
        return row["accepted_at"] if row else None

    def history(self, limit: int = 100) -> list[Run]:
        rows = self.pg.all(
            "SELECT id, sent_at, stored_at, found_at, told_at, problem FROM canary_runs "
            "ORDER BY sent_at DESC LIMIT %s", [limit],
        )  # fmt: skip
        return [Run(**r) for r in rows]

    def age(self) -> float | None:
        """Seconds since the last event that came through completely, for the monitoring."""
        if not self.is_on:
            return None
        row = self.pg.one(
            "SELECT extract(epoch FROM now() - coalesce(max(sent_at) FILTER (WHERE told_at IS NOT "
            "NULL), min(sent_at))) AS age FROM canary_runs"
        )
        return float(row["age"]) if row and row["age"] is not None else 0.0
