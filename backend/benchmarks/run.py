"""Repeatable performance benchmark.

Usage: python -m benchmarks.run --events 5000000

Creates its own databases and accounts, fills them with a deterministic dataset, measures
ingestion and the queries that the application really runs, then drops everything.
"""

import argparse
import json
import os
import platform
import statistics
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from app.ai.catalog import build_catalog
from app.ai.sql_guard import SqlGuard
from app.cli.migrate import apply_accounts, apply_migrations, connect
from app.core.clickhouse import Database
from app.core.config import AdminSettings, Settings
from app.core.logging import configure_logging
from app.services.dashboards import DashboardService
from app.services.event_schemas import SchemaRegistry
from app.services.explorer import EventQuery, ExplorerService
from app.services.ingestion import IngestionService, parse_events
from app.services.sample_data import DATASETS, Generator
from app.services.semantic import Filters, TimeRange

ACCOUNTS: dict[str, Any] = {
    "analytics_db": "bench_analytics", "app_db": "bench_app",
    "clickhouse_rw_user": "bench_rw", "clickhouse_ro_user": "bench_ro",
    "clickhouse_ai_user": "bench_ai", "clickhouse_rw_password": SecretStr("bench-rw"),
    "clickhouse_ro_password": SecretStr("bench-ro"),
    "clickhouse_ai_password": SecretStr("bench-ai"),
    "clickhouse_ingest_user": "bench_ingest",
    "clickhouse_ingest_password": SecretStr("bench-ingest"),
    "dashboard_max_execution_seconds": 60, "ai_max_execution_seconds": 60,
    "ai_max_rows_to_read": 2_000_000_000, "ai_max_queries_per_hour": 1_000_000,
}  # fmt: skip
DAYS = 90
GENERATION_BATCH = 1_000_000

# Every value is a hash of the row number, so each run stores the same shape of data.
FILL = """
INSERT INTO bench_analytics.events
    (event_id, timestamp, category, event_name, source, environment, user_id, session_id,
     account_id, country, platform, plan, product, endpoint, status, status_code, duration_ms,
     revenue, message, properties, batch_id, schema_version, retention_days)
WITH
    cityHash64(number, 1) AS h1, cityHash64(number, 2) AS h2, cityHash64(number, 3) AS h3,
    ['api_request', 'api_request', 'api_request', 'api_request', 'api_request', 'page_viewed',
     'page_viewed', 'feature_used', 'job_completed', 'order_completed'][1 + h1 % 10] AS name,
    name = 'api_request' AS is_api, name = 'order_completed' AS is_order,
    is_api AND h2 % 100 < 2 AS failed
SELECT
    toUUID(concat(substring(hex(MD5(toString(number))), 1, 8), '-0000-4000-8000-',
           substring(hex(MD5(toString(number))), 9, 12))),
    {end:DateTime64(3, 'UTC')} - toIntervalSecond(intDiv(h3, 7) % {seconds:UInt32}),
    if(is_api OR name = 'job_completed', 'application', 'business'), name,
    multiIf(is_api, ['api-gateway', 'auth', 'checkout'][1 + h2 % 3], is_order, 'checkout',
            name = 'job_completed', 'worker', 'web-app'),
    'production', concat('user_', toString(intDiv(h2, 11) % 200000)),
    concat('sess_', toString(intDiv(h2, 13) % 2000000)),
    concat('acct_', toString(intDiv(h2, 11) % 5000)),
    ['US', 'US', 'US', 'GB', 'DE', 'IN', 'BR', 'JP'][1 + intDiv(h1, 17) % 8],
    ['web', 'web', 'ios', 'android'][1 + intDiv(h1, 19) % 4],
    ['free', 'free', 'starter', 'pro', 'enterprise'][1 + intDiv(h2, 11) % 5],
    if(is_order, ['Insights', 'Automation', 'Storage', 'Support'][1 + h2 % 4], ''),
    if(is_api, ['/v1/events', '/v1/reports', '/v1/search', '/v1/login', '/v1/checkout'][1 + h2 % 5], ''),
    if(failed, 'error', 'ok'), if(is_api, if(failed, 500, 200), 0),
    if(is_api, 20 + (h3 % 100000) / 250, NULL),
    if(is_order, toDecimal64(10 + h3 % 200, 2), toDecimal64(0, 2)), '',
    map('path', concat('/page/', toString(h1 % 50))), generateUUIDv4(), 1, 3650
FROM numbers({first:UInt64}, {count:UInt64})
"""  # noqa: E501


def measure(run: Callable[[], Any], repeat: int) -> dict[str, float]:
    run()  # warm-up, not counted
    times = []
    for _ in range(repeat):
        started = time.perf_counter()
        run()
        times.append((time.perf_counter() - started) * 1000)
    times.sort()
    return {
        "p50_ms": round(statistics.median(times), 1),
        "p95_ms": round(times[min(len(times) - 1, int(0.95 * len(times)))], 1),
    }


def drop(admin: Any) -> None:
    for database in ("bench_analytics", "bench_app"):
        admin.command(f"DROP DATABASE IF EXISTS {database} SYNC")
    admin.command("DROP USER IF EXISTS bench_rw, bench_ro, bench_ai, bench_ingest")
    admin.command("DROP SETTINGS PROFILE IF EXISTS bench_ro_profile, bench_ai_profile")
    admin.command("DROP QUOTA IF EXISTS bench_ai_quota")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=5_000_000)
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--output", type=Path, help="write the results to this JSON file")
    args = parser.parse_args()
    configure_logging("WARNING")

    admin_settings = AdminSettings(**ACCOUNTS)
    settings = Settings(jwt_secret=SecretStr("benchmark-only-secret-benchmark-only"),
                        app_env="test", seed_demo_users=False, **ACCOUNTS)  # fmt: skip
    admin = connect(admin_settings, attempts=3)

    drop(admin)
    try:
        apply_migrations(admin, admin_settings)
        apply_accounts(admin, admin_settings)
        results = run_all(admin, settings, args.events, args.repeat)
    finally:
        drop(admin)
    print_table(results)
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 0


def run_all(admin: Any, settings: Settings, events: int, repeat: int) -> dict[str, Any]:
    db = Database(settings)
    end = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)

    # 1. The Python import path: validate, convert and insert.
    registry = SchemaRegistry(db)
    registry.ensure_builtin()
    sample = list(Generator(DATASETS["demo-telemetry"], end).events())
    started = time.perf_counter()
    report = IngestionService(db, registry, settings).ingest(
        parse_events(sample), actor_email="benchmark", origin="benchmark", file_format="json"
    )
    import_seconds = time.perf_counter() - started
    assert report.rejected == 0
    for table in ("events", "events_hourly", "revenue_daily"):
        admin.command(f"TRUNCATE TABLE bench_analytics.{table}")

    # 2. Server-side fill, with both materialized views attached.
    started = time.perf_counter()
    for first in range(0, events, GENERATION_BATCH):
        admin.command(FILL, parameters={
            "end": end, "seconds": DAYS * 86400, "first": first,
            "count": min(GENERATION_BATCH, events - first),
        })  # fmt: skip
    fill_seconds = time.perf_counter() - started
    for table in ("events", "events_hourly", "revenue_daily"):
        admin.command(f"OPTIMIZE TABLE bench_analytics.{table} FINAL")
    sizes = admin.query(
        "SELECT table, sum(rows), sum(bytes_on_disk) FROM system.parts "
        "WHERE database = 'bench_analytics' AND active GROUP BY table ORDER BY table"
    ).result_rows

    # 3. The queries that the application runs.
    dashboards, explorer = DashboardService(db), ExplorerService(db)
    guard = SqlGuard(build_catalog("bench_analytics"), settings.ai_max_result_rows)
    month = TimeRange(start=end - timedelta(days=30), end=end)
    quarter = TimeRange(start=end - timedelta(days=DAYS), end=end)
    no_filters, pro = Filters(), Filters(plan=["pro"])
    assistant_sql = guard.check(
        "SELECT country, uniqIf(user_id, user_id != '') AS active_user_count FROM events "
        "WHERE timestamp >= now() - INTERVAL 30 DAY GROUP BY country "
        "ORDER BY active_user_count DESC"
    ).sql
    page = EventQuery(range=month, filters=Filters(event_name=["order_completed"]))
    cases: dict[str, Callable[[], Any]] = {
        "KPI cards, 30 days, rollup": lambda: dashboards.overview(month, no_filters),
        "KPI cards, 30 days, raw table":
            lambda: dashboards.overview(month, no_filters, force_raw=True),
        "KPI cards, 30 days, plan filter (raw)": lambda: dashboards.overview(month, pro),
        "Revenue by day, 90 days, rollup":
            lambda: dashboards.timeseries("revenue", quarter, no_filters),
        "p95 latency by service, 90 days, rollup":
            lambda: dashboards.timeseries("latency_p95", quarter, no_filters, group_by="source"),
        "p95 latency by service, 90 days, raw table":
            lambda: dashboards.timeseries("latency_p95", quarter, no_filters, group_by="source",
                                          force_raw=True),
        "Revenue by product, 90 days (raw)":
            lambda: dashboards.breakdown("revenue", "product", quarter, no_filters),
        "Explorer, newest 50 orders of 30 days": lambda: explorer.page(page),
        "Assistant, active users by country": lambda: db.query(assistant_sql, account="ai"),
    }  # fmt: skip
    queries = {name: measure(run, repeat) for name, run in cases.items()}
    return {
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "machine": {"cpus": os.cpu_count(), "platform": platform.platform(),
                    "python": platform.python_version(),
                    "clickhouse": str(admin.command("SELECT version()"))},
        "events": events, "days": DAYS, "repeat": repeat,
        "import": {"events": report.accepted, "seconds": round(import_seconds, 2),
                   "events_per_second": round(report.accepted / import_seconds)},
        "server_side_fill": {"seconds": round(fill_seconds, 2),
                             "events_per_second": round(events / fill_seconds)},
        "tables": {name: {"rows": rows, "megabytes": round(size / 1e6, 1)}
                   for name, rows, size in sizes},
        "queries": queries,
    }  # fmt: skip


def print_table(r: dict[str, Any]) -> None:
    print(f"\n{r['events']:,} events over {r['days']} days, {r['machine']['cpus']} CPUs, "
          f"ClickHouse {r['machine']['clickhouse']}")  # fmt: skip
    print(f"Import through Python: {r['import']['events_per_second']:,} events/s")
    print(f"Insert inside ClickHouse: {r['server_side_fill']['events_per_second']:,} events/s")
    for name, table in r["tables"].items():
        print(f"{name}: {table['rows']:,} rows, {table['megabytes']} MB")
    print(f"\n{'Query':<46}{'p50 ms':>10}{'p95 ms':>10}")
    for name, q in r["queries"].items():
        print(f"{name:<46}{q['p50_ms']:>10}{q['p95_ms']:>10}")


if __name__ == "__main__":
    sys.exit(main())
