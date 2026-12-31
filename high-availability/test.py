"""Starts the cluster on this computer, writes without a pause, and takes one server after the
other away. Prints what was lost, what came twice, and how long nothing could be written.

Usage, from the folder backend and with its Python packages:
    python ../high-availability/test.py [events] [keepers] [cases]
"""

import json
import os
import secrets
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
os.environ |= {
    "CLICKHOUSE_ADMIN_PASSWORD": secrets.token_hex(12), "CLUSTER_SECRET": secrets.token_hex(12),
    "POSTGRES_ADMIN_PASSWORD": secrets.token_hex(12), "REPLICATION_PASSWORD": secrets.token_hex(12),
    "CLICKHOUSE_RW_PASSWORD": "rw-1", "CLICKHOUSE_RO_PASSWORD": "ro-1",
    "CLICKHOUSE_AI_PASSWORD": "ai-1", "CLICKHOUSE_INGEST_PASSWORD": "in-1",
    "POSTGRES_APP_PASSWORD": "app-1", "CLICKHOUSE1_PORT": "38123", "CLICKHOUSE2_PORT": "38124",
    "POSTGRES1_PORT": "35432", "POSTGRES2_PORT": "35433", "CLICKHOUSE_MEMORY": "2g",
    "CLICKHOUSE_PORT": "8123", "POSTGRES_PORT": "5432",
    "ANALYTICS_DB": "analytics", "APP_DB": "app",
    "HA_NETWORK": "orisoc-ha-test", "COMPOSE_PROJECT_NAME": "orisoc-ha-test",
}  # fmt: skip

from app.cli import migrate  # noqa: E402
from app.core.clickhouse import Database  # noqa: E402
from app.core.config import AdminSettings  # noqa: E402
from app.core.errors import AppError  # noqa: E402
from app.core.postgres import Postgres, open_pool  # noqa: E402
from app.siem.detector import Detector, IntelSettings  # noqa: E402
from app.siem.schema import COLUMNS, Origin, as_list, normalize  # noqa: E402

NAMES = uuid5(UUID(int=0), "ha")
results: list[tuple[str, str]] = []


def compose(*words: str) -> str:
    return subprocess.run(["docker", "compose", "-f", str(HERE / "compose.yml"), *words],  # noqa: S603, S607
                          check=True, capture_output=True, text=True).stdout  # fmt: skip


def address(service: str) -> str:
    number = compose("ps", "-q", "-a", service).strip()
    found = subprocess.run(["docker", "inspect", number], check=True, capture_output=True)  # noqa: S603, S607
    networks = json.loads(found.stdout)[0]["NetworkSettings"]["Networks"]
    return str(next(iter(networks.values()))["IPAddress"])


def say(what: str, value: object) -> None:
    results.append((what, str(value)))
    print(f"{what}: {value}", flush=True)


class Writer(threading.Thread):
    """Repeats what failed with the same number, as the collector does."""

    def __init__(self, write: Any) -> None:
        super().__init__(daemon=True)
        self.write, self.done, self.times = write, 0, list[float]()
        self.stopped = threading.Event()
        self.errors = 0
        self.start()

    def run(self) -> None:
        while not self.stopped.is_set():
            try:
                self.write(self.done)
            except AppError:
                self.errors += 1
                time.sleep(0.2)
                continue
            self.done += 1
            self.times.append(time.monotonic())
            time.sleep(0.05)

    def longest_gap(self, since: float) -> float:
        times = [t for t in self.times if t >= since - 1]
        return round(max((b - a for a, b in pairwise(times)), default=0), 1)

    def wait(self, more: int, seconds: float = 120) -> None:
        target, end = self.done + more, time.monotonic() + seconds
        while self.done < target:
            if time.monotonic() > end:
                raise TimeoutError(f"Only {self.done} of {target} were written")
            time.sleep(0.1)


def main() -> int:
    compose("up", "-d", "--wait")
    settings = AdminSettings(
        clickhouse_host=f"{address('clickhouse1')},{address('clickhouse2')}",
        postgres_host=f"{address('postgres1')},{address('postgres2')}", clickhouse_replicated=True,
    )  # fmt: skip
    os.environ["CLICKHOUSE_HOST"] = settings.clickhouse_host
    os.environ["POSTGRES_HOST"] = settings.postgres_host
    os.environ["CLICKHOUSE_REPLICATED"] = "true"
    for _ in range(2):  # a second time changes nothing
        if migrate.main():
            return 1
    parts = {"events": events, "keepers": keepers, "cases": cases}
    chosen = sys.argv[1:] or list(parts)
    ok = all(parts[name](settings) for name in chosen)
    print("\n" + "\n".join(f"| {a} | {b} |" for a, b in results))
    return 0 if ok else 1


def events(settings: AdminSettings) -> bool:
    db = Database(settings)
    size = 100

    def write(number: int) -> None:
        now = datetime.now(UTC)
        rows = []
        for i in range(size):
            event = {"action": "logon", "category": "authentication", "user": f"u{i}",
                     "message": f"{number}"}  # fmt: skip
            name = uuid5(NAMES, f"{number}/{i}")
            origin = Origin("HA", "ha", 30)
            rows.append(
                as_list(normalize(event, origin=origin, received_at=now, event_id=name, raw="x"))
            )
        db.insert(f"{db.analytics}.security_events", rows, COLUMNS, account="ingest",
                  dedup_token=str(uuid5(NAMES, str(number))))  # fmt: skip

    writer = Writer(write)
    writer.wait(40)
    for service in ("clickhouse1", "clickhouse2"):
        at = time.monotonic()
        compose("kill", service)
        writer.wait(60)
        say(
            f"{service} killed: longest time without a stored batch, seconds",
            writer.longest_gap(at),
        )
        compose("up", "-d", "--wait", service)
        writer.wait(40)
        behind = time.monotonic()
        while time.monotonic() - behind < 120 and delay(settings, service):
            time.sleep(0.5)
        say(
            f"{service} back: seconds until its copy was complete",
            round(time.monotonic() - behind, 1),
        )
    writer.stopped.set()
    writer.join()
    db.close()
    wanted, good = writer.done * size, True
    for host in settings.clickhouse_host.split(","):
        one = Database(settings.model_copy(update={"clickhouse_host": host}))
        for _ in range(60):
            total, unique = one.query(
                f"SELECT count(), uniqExact(event_id) FROM {one.analytics}.security_events"
            ).rows[0]
            if total >= wanted:
                break
            time.sleep(1)
        hourly = one.query(f"SELECT sum(events) FROM {one.analytics}.security_hourly").rows[0][0]
        say("events accepted, stored, different, and in the hourly table, on one server",
            f"{wanted}, {total}, {unique}, {hourly}")  # fmt: skip
        good &= total == unique == hourly == wanted
        one.close()
    return good


def delay(settings: AdminSettings, service: str) -> int:
    host = settings.clickhouse_host.split(",")[0 if service == "clickhouse1" else 1]
    one = Database(settings.model_copy(update={"clickhouse_host": host}))
    try:
        client = migrate.connect(settings.model_copy(update={"clickhouse_host": host}))
        return int(client.query(
            "SELECT sum(queue_size) + countIf(is_readonly) FROM system.replicas"
        ).result_rows[0][0])  # fmt: skip
    finally:
        one.close()


def keepers(settings: AdminSettings) -> bool:
    db = Database(settings)

    def write() -> None:
        db.insert(f"{db.app}.audit_log", [["ha", "x"]], ["action", "resource"])

    write()
    compose("stop", "keeper1")
    time.sleep(12)
    write()
    say("one keeper gone", "events are stored and found")
    compose("stop", "keeper2")
    time.sleep(12)
    try:
        write()
        written = True
    except AppError:
        written = False
    readable = db.query(f"SELECT count() FROM {db.analytics}.security_events").rows[0][0] > 0
    say("two keepers gone", f"writing {'works' if written else 'waits'}, reading "
        f"{'works' if readable else 'fails'}")  # fmt: skip
    compose("start", "keeper1", "keeper2")
    for _ in range(90):
        try:
            write()
            break
        except AppError:
            time.sleep(1)
    else:
        return False
    db.close()
    return readable and not written


def cases(settings: AdminSettings) -> bool:
    pool = open_pool(settings)
    pg = Postgres(pool, "default")

    def write(number: int) -> None:
        pg.run("INSERT INTO cases (id, number, title, severity, created_by) "
               "VALUES (%s, %s, 'ha', 'low', 'ha') "
               "ON CONFLICT DO NOTHING", [uuid5(NAMES, f"case {number}"), number])  # fmt: skip

    # Two detectors: one works, also after the failover.
    detectors = [Detector(IntelSettings()) for _ in range(2)]
    before = [d.is_leader() for d in detectors]
    writer = Writer(write)
    writer.wait(60)
    script = str(HERE / "postgres-failover.sh")
    at = time.monotonic()
    compose("kill", "postgres1")
    time.sleep(3)  # somebody notices
    decided = time.monotonic()
    subprocess.run([script, "promote", "postgres2"], check=True)  # noqa: S603
    writer.wait(60)
    say("PostgreSQL: seconds without a stored case, with 3 to notice", writer.longest_gap(at))
    say("PostgreSQL: seconds from the decision until cases were stored",
        round(next(t for t in writer.times if t > decided) - decided, 1))  # fmt: skip
    after = []
    for d in detectors:
        try:
            after.append(d.is_leader())
        except AppError:
            after.append(d.is_leader())
    say("detectors that work, before and after", f"{sum(before)}, {sum(after)}")
    subprocess.run([script, "rejoin", "postgres1"], check=True)  # noqa: S603
    writer.wait(20)
    writer.stopped.set()
    writer.join()
    row = pg.one("SELECT count(*) AS n FROM cases WHERE title = 'ha'")
    found = row["n"] if row else 0
    say("cases accepted, and found after the failover", f"{writer.done}, {found}")
    # Back to the first server, planned: nothing may be lost.
    subprocess.run([script, "promote", "postgres1"], check=True)  # noqa: S603
    subprocess.run([script, "rejoin", "postgres2"], check=True)  # noqa: S603
    for _ in range(20):
        try:
            again = pg.one("SELECT count(*) AS n FROM cases WHERE title = 'ha'")
            break
        except AppError:
            time.sleep(1)
    say("cases after the way back", again["n"] if again else 0)
    print(subprocess.run([script, "status"], capture_output=True, text=True).stdout)  # noqa: S603
    for d in detectors:
        d.close()
    pool.close()
    return sum(before) == sum(after) == 1 and bool(again) and again["n"] == found and (
        writer.done - found <= 1)  # fmt: skip


if __name__ == "__main__":
    code = 1
    try:
        code = main()
    finally:
        if os.environ.get("KEEP") != "yes":
            subprocess.run(["docker", "compose", "-f", str(HERE / "compose.yml"), "down", "-v"],  # noqa: S603, S607
                           check=False, capture_output=True)  # fmt: skip
    sys.exit(code)
