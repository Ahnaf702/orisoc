"""Performance of log collection, log search and detection.

Usage: python -m benchmarks.security --events 5000000

Works like benchmarks.run: its own databases, a repeatable data set, and nothing stays behind.
"""

import argparse
import asyncio
import json
import os
import platform
import resource
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import SecretStr

from app.cli.migrate import apply_accounts, apply_migrations, connect
from app.core.clickhouse import Database
from app.core.config import AdminSettings, CollectorSettings, Settings
from app.core.logging import configure_logging
from app.services.semantic import TimeRange
from app.siem.collector import Collector
from app.siem.demo import SocDemo, as_text
from app.siem.engine import Engine
from app.siem.logs import LogQuery, LogSearchService
from app.siem.pipeline import Incoming, Pipeline, Source
from app.siem.schema import COLUMNS
from app.siem.soc import SocService
from benchmarks.run import ACCOUNTS, drop, measure

DAYS = 7


class Running:
    """The real collector in a thread, on ports that the system picks."""

    def __init__(self, settings: CollectorSettings) -> None:
        self.settings = settings
        self.ready = threading.Event()
        self.thread = threading.Thread(target=lambda: asyncio.run(self._main()))

    async def _main(self) -> None:
        self.collector = Collector(self.settings)
        self.loop = asyncio.get_running_loop()
        task = asyncio.create_task(self.collector.run())
        while not self.collector.tcp_port:
            await asyncio.sleep(0.01)
        self.ready.set()
        await task

    def __enter__(self) -> Collector:
        self.thread.start()
        self.ready.wait()
        return self.collector

    def __exit__(self, *_: object) -> None:
        self.loop.call_soon_threadsafe(self.collector.stop)
        self.thread.join()


def collect(admin: Any, lines: list[str], folder: Path) -> dict[str, Any]:
    """Send lines to the collector as fast as TCP takes them, until all are stored."""
    settings = CollectorSettings(
        syslog_host="127.0.0.1", syslog_port=0, spool_dir=folder, log_level="ERROR", **ACCOUNTS
    )
    data = "".join(line.replace("\n", " ") + "\n" for line in lines).encode()
    count = "SELECT count() FROM bench_analytics.security_events"
    with Running(settings) as collector:
        cpu = resource.getrusage(resource.RUSAGE_SELF).ru_utime
        started = time.perf_counter()
        with socket.create_connection(("127.0.0.1", collector.tcp_port)) as tcp:
            tcp.sendall(data)
        while admin.query(count).result_rows[0][0] < len(lines):
            time.sleep(0.05)
        seconds = time.perf_counter() - started
        cpu = resource.getrusage(resource.RUSAGE_SELF).ru_utime - cpu
        dropped = collector.stats["dropped"]
    return {"events": len(lines), "seconds": round(seconds, 2), "dropped": dropped,
            "events_per_second": round(len(lines) / seconds),
            "cpu_seconds_per_million": round(cpu / len(lines) * 1e6)}  # fmt: skip


def fill(admin: Any, db: Database, events: int, end: datetime) -> dict[str, Any]:
    """Demo logs of a few hours, copied over a week with new ids and addresses."""
    pipeline = Pipeline("bench")
    items = [Incoming(payload, stamp, sender, Source("Bench"))
             for stamp, sender, payload in SocDemo(end).background()]  # fmt: skip
    batch = pipeline.process(items, uuid4())
    db.insert("bench_analytics.security_events", batch.rows, COLUMNS, account="ingest")
    base = len(items)
    admin.command("CREATE TABLE bench_analytics.seed AS bench_analytics.security_events "
                  "ENGINE = Memory")  # fmt: skip
    admin.command("INSERT INTO bench_analytics.seed SELECT * FROM bench_analytics.security_events")
    for table in ("security_events", "security_hourly", "source_activity"):
        admin.command(f"TRUNCATE TABLE bench_analytics.{table}")
    changed = {
        "event_id": "generateUUIDv4()",
        "timestamp": "{end:DateTime64(3, 'UTC')} - toIntervalMillisecond("
        "cityHash64(event_id, n) % {span:UInt64})",
        "src_ip": "if(src_ip LIKE '192.0.2.%', concat('100.64.', toString(n % 256), '.', "
        "splitByChar('.', src_ip)[4]), src_ip)",
        "retention_days": "3650",
    }
    sql = (
        f"INSERT INTO bench_analytics.security_events ({', '.join(COLUMNS)}) "
        f"SELECT {', '.join(changed.get(c, f's.{c}') for c in COLUMNS)} "
        "FROM bench_analytics.seed AS s CROSS JOIN "
        "(SELECT number + {first:UInt64} AS n FROM numbers({step:UInt64})) AS copies"
    )
    started = time.perf_counter()
    copies, step = -(-events // base), 50
    for first in range(0, copies, step):
        admin.command(sql, parameters={"end": end, "span": DAYS * 86_400_000, "first": first,
                                       "step": min(step, copies - first)})  # fmt: skip
    seconds = time.perf_counter() - started
    admin.command("OPTIMIZE TABLE bench_analytics.security_events FINAL")
    admin.command("OPTIMIZE TABLE bench_analytics.security_hourly FINAL")
    rows = copies * base
    return {
        "events": rows,
        "seconds": round(seconds, 1),
        "events_per_second": round(rows / seconds),
    }


def run_all(admin: Any, settings: Settings, args: argparse.Namespace) -> dict[str, Any]:
    db = Database(settings)
    now = datetime.now(UTC)
    raw = [x for x in SocDemo(now).background() if isinstance(x[2], str)]
    lines = (as_text(raw).split("\n") * (args.lines // len(raw) + 1))[: args.lines]
    with tempfile.TemporaryDirectory() as folder:
        collected = collect(admin, lines, Path(folder))
    for table in ("security_events", "security_hourly", "source_activity"):
        admin.command(f"TRUNCATE TABLE bench_analytics.{table}")

    filled = fill(admin, db, args.events, now)
    size, raw_size = admin.query(
        "SELECT sum(bytes_on_disk), "
        "(SELECT sum(length(raw)) FROM bench_analytics.security_events) FROM system.parts "
        "WHERE database = 'bench_analytics' AND table = 'security_events' AND active"
    ).result_rows[0]

    logs, soc = LogSearchService(db), SocService(db)
    day = TimeRange(start=now - timedelta(days=1), end=now)
    week = TimeRange(start=now - timedelta(days=DAYS), end=now)

    def search(query: str, time_range: TimeRange) -> Callable[[], Any]:
        return lambda: logs.search(LogQuery(range=time_range, query=query))

    cases = {
        "Newest events, 24 hours": search("", day),
        "Failed logons, 7 days": search("action:logon outcome:failure", week),
        "One rare address, 7 days": search("src_ip:100.64.77.21", week),
        "A network, 24 hours": search("src_ip:100.64.77.0/24", day),
        "A word in the original text, 7 days": search('"4625"', week),
        "Any part of the original text, 24 hours": search("*WINWORD*", day),
        "Most common users, 7 days": lambda: logs.top_values("action:logon", week, "user"),
        "Security overview, 24 hours": lambda: soc.overview(day),
        "Report, 7 days": lambda: soc.report(week),
    }
    queries = {name: measure(run, args.repeat) for name, run in cases.items()}
    engine = Engine(db, settings)
    engine.rules.ensure_builtin()
    started = time.perf_counter()
    engine.run_all(now)
    first_run = time.perf_counter() - started
    time.sleep(65)  # rules look again at events that were stored in the last minute
    ordinary = measure(lambda: engine.run_all(datetime.now(UTC)), 5)
    return {
        "date": now.isoformat(timespec="seconds"),
        "machine": {"cpus": os.cpu_count(), "platform": platform.platform(),
                    "python": platform.python_version(),
                    "clickhouse": str(admin.command("SELECT version()"))},
        "days": DAYS, "repeat": args.repeat, "collector": collected, "server_side_fill": filled,
        "security_events_megabytes": round(size / 1e6, 1),
        "raw_megabytes": round(raw_size / 1e6, 1),
        "queries": queries,
        "detection": {"rules": len(engine.rules.all()), "first_run_24_hours_s": round(first_run, 1),
                      "ordinary_run": ordinary},
    }  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=5_000_000)
    parser.add_argument("--lines", type=int, default=300_000, help="lines for the collector")
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--output", type=Path, help="write the results to this JSON file")
    args = parser.parse_args()
    configure_logging("ERROR")
    admin_settings = AdminSettings(**ACCOUNTS)
    settings = Settings(jwt_secret=SecretStr("benchmark-only-secret-benchmark-only"),
                        app_env="test", seed_demo_users=False, **ACCOUNTS)  # fmt: skip
    admin = connect(admin_settings, attempts=3)
    drop(admin)
    try:
        apply_migrations(admin, admin_settings)
        apply_accounts(admin, admin_settings)
        r = run_all(admin, settings, args)
    finally:
        drop(admin)
    print(f"\nCollector: {r['collector']['events_per_second']:,} events/s, "
          f"{r['collector']['dropped']} dropped")  # fmt: skip
    print(f"Stored: {r['server_side_fill']['events']:,} events over {DAYS} days, "
          f"{r['security_events_megabytes']} MB on disk, "
          f"{r['raw_megabytes']} MB of log text")  # fmt: skip
    print(f"\n{'Query':<46}{'p50 ms':>10}{'p95 ms':>10}")
    for name, q in r["queries"].items():
        print(f"{name:<46}{q['p50_ms']:>10}{q['p95_ms']:>10}")
    d = r["detection"]
    print(f"\n{d['rules']} rules: {d['first_run_24_hours_s']} s for the first 24 hours, then "
          f"{d['ordinary_run']['p50_ms']} ms per run")  # fmt: skip
    if args.output:
        args.output.write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
