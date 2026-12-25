"""Apply versioned migrations, then create or update the ClickHouse accounts.

Usage: python -m app.cli.migrate
Safe to run on every start: applied files are skipped, and accounts are converged.
"""

import hashlib
import logging
import re
import secrets
import sys
import time
from pathlib import Path

import clickhouse_connect
from clickhouse_connect.driver.client import Client
from clickhouse_connect.driver.exceptions import ClickHouseError

from app.ai.catalog import build_catalog
from app.core.config import AdminSettings
from app.core.logging import configure_logging

logger = logging.getLogger("migrate")

# The driver reads the settings list (about 1,400 rows) when it connects. The row limit that
# users see is the LIMIT that the SQL guard writes; this one is the backstop.
DRIVER_RESULT_ROWS = 5000

_FILE_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")


def split_statements(sql: str) -> list[str]:
    """Split on semicolons that are outside quotes and comments."""
    statements: list[str] = []
    current: list[str] = []
    i, quote = 0, ""
    while i < len(sql):
        char = sql[i]
        if quote:
            current.append(char)
            if char == "\\" and i + 1 < len(sql):
                current.append(sql[i + 1])
                i += 1
            elif char == quote:
                quote = ""
        elif sql.startswith("--", i):
            end = sql.find("\n", i)
            i = len(sql) if end == -1 else end
            continue
        elif sql.startswith("/*", i):
            end = sql.find("*/", i)
            i = len(sql) if end == -1 else end + 2
            continue
        elif char in "'\"`":
            quote = char
            current.append(char)
        elif char == ";":
            statements.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        i += 1
    statements.append("".join(current).strip())
    return [s for s in statements if s]


def render(sql: str, settings: AdminSettings) -> str:
    return sql.replace("${ANALYTICS_DB}", settings.analytics_db).replace(
        "${APP_DB}", settings.app_db
    )


def connect(settings: AdminSettings, attempts: int = 30) -> Client:
    for attempt in range(1, attempts + 1):
        try:
            return clickhouse_connect.get_client(
                host=settings.clickhouse_host,
                port=settings.clickhouse_port,
                secure=settings.clickhouse_secure,
                username=settings.clickhouse_admin_user,
                password=settings.clickhouse_admin_password.get_secret_value(),
                connect_timeout=5,
                send_receive_timeout=600,
                autogenerate_session_id=False,
            )
        except ClickHouseError as exc:
            if "AUTHENTICATION_FAILED" in str(exc) or attempt == attempts:
                raise
            logger.info("waiting_for_clickhouse", extra={"attempt": attempt})
            time.sleep(2)
    raise RuntimeError("unreachable")


def apply_migrations(client: Client, settings: AdminSettings) -> list[str]:
    table = f"{settings.app_db}.schema_migrations"
    client.command(f"CREATE DATABASE IF NOT EXISTS {settings.app_db}")
    client.command(
        f"CREATE TABLE IF NOT EXISTS {table} (version String, checksum String, "
        "applied_at DateTime('UTC') DEFAULT now()) ENGINE = MergeTree ORDER BY version"
    )
    rows = client.query(f"SELECT version, checksum FROM {table}").result_rows
    applied: dict[str, str] = {row[0]: row[1] for row in rows}
    done: list[str] = []
    for path in migration_files(settings.migrations_dir):
        source = path.read_text(encoding="utf-8")
        checksum = hashlib.sha256(source.encode()).hexdigest()
        if path.name in applied:
            if applied[path.name] != checksum:
                raise RuntimeError(
                    f"{path.name} changed after it was applied. Add a new migration instead."
                )
            continue
        # ClickHouse DDL is not transactional, so every statement must be safe to repeat.
        for statement in split_statements(render(source, settings)):
            client.command(statement)
        client.insert(table, [[path.name, checksum]], column_names=["version", "checksum"])
        logger.info("migration_applied", extra={"version": path.name})
        done.append(path.name)
    return done


def migration_files(directory: Path) -> list[Path]:
    files = sorted(directory.glob("*.sql"))
    if not files:
        raise RuntimeError(f"No migrations found in {directory}")
    if bad := [f.name for f in files if not _FILE_NAME.match(f.name)]:
        raise RuntimeError(f"Bad migration file names: {bad}")
    return files


def _ensure_user(client: Client, name: str, password: str) -> None:
    if not password:
        raise RuntimeError(f"No password is set for the ClickHouse account {name}")
    # Hash here, so that the plain password never reaches the server's query log.
    salt = secrets.token_hex(16)
    digest = hashlib.sha256((password + salt).encode()).hexdigest()
    auth = f"IDENTIFIED WITH sha256_hash BY '{digest}' SALT '{salt}'"
    client.command(f"CREATE USER IF NOT EXISTS {name} {auth}")
    client.command(f"ALTER USER {name} {auth}")


def apply_accounts(client: Client, s: AdminSettings) -> None:
    rw, ro, ai = s.clickhouse_rw_user, s.clickhouse_ro_user, s.clickhouse_ai_user
    ingest = s.clickhouse_ingest_user
    _ensure_user(client, rw, s.clickhouse_rw_password.get_secret_value())
    _ensure_user(client, ro, s.clickhouse_ro_password.get_secret_value())
    _ensure_user(client, ai, s.clickhouse_ai_password.get_secret_value())
    _ensure_user(client, ingest, s.clickhouse_ingest_password.get_secret_value())

    # CONST stops the account from changing a limit, even where readonly would allow it.
    client.command(f"""
        CREATE SETTINGS PROFILE OR REPLACE {ro}_profile SETTINGS
            readonly = 2,
            max_execution_time = {s.dashboard_max_execution_seconds} CONST,
            max_memory_usage = {s.dashboard_max_memory_bytes} CONST,
            max_result_rows = 1000001 CONST,
            max_concurrent_queries_for_user = 40 CONST,
            allow_ddl = 0 CONST
        TO {ro}""")
    client.command(f"""
        CREATE SETTINGS PROFILE OR REPLACE {ai}_profile SETTINGS
            readonly = 1,
            max_execution_time = {s.ai_max_execution_seconds} CONST,
            timeout_before_checking_execution_speed = 0 CONST,
            max_rows_to_read = {s.ai_max_rows_to_read} CONST,
            max_memory_usage = {s.ai_max_memory_bytes} CONST,
            max_result_rows = {max(s.ai_max_result_rows, DRIVER_RESULT_ROWS)} CONST,
            max_result_bytes = 10000000 CONST,
            max_threads = 4 CONST,
            max_subquery_depth = 10 CONST,
            max_concurrent_queries_for_user = 8 CONST,
            allow_ddl = 0 CONST,
            allow_introspection_functions = 0 CONST
        TO {ai}""")
    client.command(f"""
        CREATE QUOTA OR REPLACE {ai}_quota
            FOR INTERVAL 1 hour MAX queries = {s.ai_max_queries_per_hour},
                read_rows = {s.ai_max_rows_to_read * 50}
        TO {ai}""")

    for user in (rw, ro, ai, ingest):
        client.command(f"REVOKE ALL ON *.* FROM {user}")
    a, m = s.analytics_db, s.app_db
    grants = [
        f"SELECT ON {a}.* TO {ro}",
        f"SELECT ON {a}.* TO {rw}",
        f"INSERT ON {a}.events TO {rw}",
        f"ALTER UPDATE(retention_days) ON {a}.events TO {rw}",
        f"ALTER UPDATE(retention_days) ON {a}.security_events TO {rw}",
        f"INSERT ON {a}.security_events TO {ingest}",
        f"INSERT ON {m}.service_heartbeats TO {ingest}",
        *(
            f"SELECT ON {m}.{table} TO {ingest}"
            for table in ("log_sources", "custom_parsers", "indicators")
        ),
        f"SELECT ON {m}.* TO {rw}",
        *(
            f"INSERT ON {m}.{table} TO {rw}"
            for table in (
                "users",
                "revoked_tokens",
                "saved_views",
                "event_schemas",
                "ingest_batches",
                "rejected_records",
                "audit_log",
                "log_sources",
                "custom_parsers",
                "detection_rules",
                "rule_state",
                "alerts",
                "alert_state",
                "alert_activity",
                "indicators",
                "intel_lookups",
                "service_heartbeats",
            )
        ),
    ]
    # The assistant account gets named columns, taken from the catalog the SQL guard uses.
    for table in build_catalog(a).tables.values():
        grants.append(f"SELECT({', '.join(table.columns)}) ON {a}.{table.name} TO {ai}")
    for grant in grants:
        client.command(f"GRANT {grant}")
    logger.info("accounts_ready", extra={"accounts": [rw, ro, ai, ingest]})


def main() -> int:
    configure_logging()
    settings = AdminSettings()
    client = connect(settings)
    done = apply_migrations(client, settings)
    apply_accounts(client, settings)
    logger.info("migrate_done", extra={"applied": done})
    return 0


if __name__ == "__main__":
    sys.exit(main())
