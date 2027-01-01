"""Apply versioned migrations to both databases, for every tenant, and set up the accounts.

Usage: python -m app.cli.migrate
Safe to run on every start: applied files are skipped, and accounts are converged. Tenants that
were registered in the web app get their databases here.
"""

import hashlib
import logging
import re
import secrets
import sys
import time
from pathlib import Path

import clickhouse_connect
import psycopg
from clickhouse_connect.driver.client import Client
from clickhouse_connect.driver.exceptions import ClickHouseError
from psycopg import sql

from app.ai.catalog import build_catalog
from app.core.clickhouse import Database
from app.core.config import AdminSettings
from app.core.logging import configure_logging
from app.core.tenants import DEFAULT, TenantService, scoped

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
    text = sql.replace("${ANALYTICS_DB}", settings.analytics_db).replace(
        "${APP_DB}", settings.app_db
    )
    return replicated(text) if settings.clickhouse_replicated else text


def replicated(text: str) -> str:
    """The same tables, on every server of the cluster. One set of files describes both."""
    text = re.sub(r"(ENGINE = )(\w*MergeTree)\b", r"\1Replicated\2", text)
    text = text.replace("non_replicated_deduplication_window", "replicated_deduplication_window")
    return re.sub(
        r"(CREATE DATABASE IF NOT EXISTS (\w+))(?=\s*(?:;|$))",
        r"\1 ENGINE = Replicated('/orisoc/databases/\2', '{shard}', '{replica}')", text,
    )  # fmt: skip


def prepare_replicas(settings: AdminSettings) -> None:
    """The databases have to be created on each server. What is made inside of them afterwards
    reaches all servers by itself."""
    for host in settings.clickhouse_host.split(","):
        client = connect(settings.model_copy(update={"clickhouse_host": host.strip()}))
        for name in (settings.analytics_db, settings.app_db):
            client.command(replicated(f"CREATE DATABASE IF NOT EXISTS {name}"))
        client.close()


def connect(settings: AdminSettings, attempts: int = 30) -> Client:
    for attempt in range(1, attempts + 1):
        try:
            return clickhouse_connect.get_client(
                host=settings.clickhouse_host.split(",")[0].strip(),
                port=settings.clickhouse_port,
                secure=settings.clickhouse_secure,
                ca_cert=settings.clickhouse_ca_file or None,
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
    if settings.clickhouse_replicated:
        prepare_replicas(settings)
    client.command(render("CREATE DATABASE IF NOT EXISTS ${APP_DB}", settings))
    client.command(render(
        f"CREATE TABLE IF NOT EXISTS {table} (version String, checksum String, "
        "applied_at DateTime('UTC') DEFAULT now()) ENGINE = MergeTree ORDER BY version", settings,
    ))  # fmt: skip
    _check_kind(client, settings)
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


def _check_kind(client: Client, settings: AdminSettings) -> None:
    """Changing the setting does not change tables that exist, so that is refused loudly."""
    found = client.query(
        "SELECT countIf(engine LIKE 'Replicated%'), countIf(engine NOT LIKE 'Replicated%') "
        "FROM system.tables WHERE database = {d:String} AND engine LIKE '%MergeTree'",
        parameters={"d": settings.app_db},
    ).result_rows[0]
    if found[1 if settings.clickhouse_replicated else 0]:
        raise RuntimeError(
            "CLICKHOUSE_REPLICATED does not fit the tables that exist. A single server becomes a "
            "cluster by a backup and a restore, see docs/HIGH_AVAILABILITY.md."
        )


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
        *(
            f"INSERT ON {a}.{table} TO {rw}"
            for table in ("anomalies", "entity_risk", "held_events")
        ),
        f"ALTER DELETE ON {a}.held_events TO {rw}",  # when a hold is released
        f"INSERT ON {a}.security_events TO {ingest}",
        f"INSERT ON {m}.service_heartbeats TO {ingest}",
        *(
            f"SELECT ON {m}.{table} TO {ingest}"
            for table in ("log_sources", "custom_parsers", "indicators", "routing_rules", "tenants")
        ),
        f"SELECT ON {m}.* TO {rw}",
        f"SELECT ON {m}.list_entries TO {ro}",  # searches can name a list
        f"SELECT ON system.disks TO {rw}",  # for monitoring
        f"SELECT ON system.parts TO {rw}",  # for the forecast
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
                "tenants",
                "routing_rules",
                "rule_history",
                "list_entries",
            )
        ),
    ]
    # The assistant account gets named columns, taken from the catalog the SQL guard uses.
    for table in build_catalog(a).tables.values():
        grants.append(f"SELECT({', '.join(table.columns)}) ON {a}.{table.name} TO {ai}")
    for grant in grants:
        client.command(f"GRANT {grant}")
    logger.info("accounts_ready", extra={"accounts": [rw, ro, ai, ingest]})


def connect_postgres(settings: AdminSettings, attempts: int = 30) -> psycopg.Connection:
    for attempt in range(1, attempts + 1):
        try:
            return psycopg.connect(
                host=settings.postgres_host, port=settings.postgres_port,
                dbname=settings.postgres_db, user=settings.postgres_admin_user,
                password=settings.postgres_admin_password.get_secret_value(), connect_timeout=5,
            )  # fmt: skip
        except psycopg.OperationalError as exc:
            if "authentication failed" in str(exc) or attempt == attempts:
                raise
            logger.info("waiting_for_postgres", extra={"attempt": attempt})
            time.sleep(2)
    raise RuntimeError("unreachable")


def migrate_postgres(connection: psycopg.Connection, settings: AdminSettings) -> list[str]:
    """Each file runs in one transaction, so it is applied completely or not at all."""
    done = []
    with connection.transaction():
        connection.execute("SELECT pg_advisory_xact_lock(7201)")  # one migration job at a time
        connection.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, "
            "checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        applied: dict[str, str] = dict(
            connection.execute("SELECT version, checksum FROM schema_migrations").fetchall()
        )
        for path in migration_files(settings.postgres_migrations_dir):
            source = path.read_bytes()
            checksum = hashlib.sha256(source).hexdigest()
            if path.name in applied:
                if applied[path.name] != checksum:
                    raise RuntimeError(
                        f"{path.name} changed after it was applied. Add a new migration instead."
                    )
                continue
            connection.execute(source)
            connection.execute(
                "INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)",
                [path.name, checksum],
            )
            logger.info("migration_applied", extra={"version": f"postgres/{path.name}"})
            done.append(path.name)
        _postgres_account(connection, settings)
    return done


def _postgres_account(connection: psycopg.Connection, settings: AdminSettings) -> None:
    """The application's account. It owns nothing, so row-level security always applies to it."""
    name = sql.Identifier(settings.postgres_app_user)
    password = settings.postgres_app_password.get_secret_value()
    if not password:
        raise RuntimeError("No password is set for the PostgreSQL account of the application")
    known = connection.execute(
        "SELECT 1 FROM pg_roles WHERE rolname = %s", [settings.postgres_app_user]
    ).fetchone()
    if not known:
        connection.execute(sql.SQL("CREATE ROLE {} LOGIN").format(name))
    # Hashed here, so that the plain password never reaches the server's log.
    hashed = connection.pgconn.encrypt_password(
        password.encode(), settings.postgres_app_user.encode(), b"scram-sha-256"
    ).decode()
    for statement in (
        sql.SQL("ALTER ROLE {} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD {}").format(
            name, sql.Literal(hashed)
        ),
        sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(name),
        sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}").format(
            name
        ),
        sql.SQL("REVOKE ALL ON schema_migrations FROM {}").format(name),
        # Records of what people did can be added and read, nothing else.
        sql.SQL(
            "REVOKE UPDATE, DELETE ON response_audit, case_activity, asset_history FROM {}"
        ).format(name),
        sql.SQL("REVOKE UPDATE ON ai_log FROM {}").format(name),
    ):
        connection.execute(statement)


def apply_storage(client: Client, s: AdminSettings) -> bool:
    """Where old events live. Changes nothing when the table already has the wanted rule."""
    table, days = f"{s.analytics_db}.security_events", s.cold_storage_after_days
    policy, rule = client.query(
        "SELECT storage_policy, "
        "extract(create_table_query, 'toIntervalDay\\\\((\\\\d+)\\\\) TO VOLUME') "
        "FROM system.tables WHERE database = {d:String} AND name = 'security_events'",
        parameters={"d": s.analytics_db},
    ).result_rows[0]
    if str(days or "") == rule:
        return False
    expiry = "toDateTime(timestamp) + toIntervalDay(retention_days) DELETE"
    if days:
        found = client.query(
            "SELECT count() FROM system.storage_policies WHERE policy_name = 'tiered'"
        ).result_rows[0][0]
        if not found:
            raise RuntimeError(
                "COLD_STORAGE_AFTER_DAYS is set, but ClickHouse has no cold disk. Add "
                "docker-compose.cold-s3.yml or docker-compose.cold-local.yml to COMPOSE_FILE."
            )
        if policy != "tiered":
            client.command(f"ALTER TABLE {table} MODIFY SETTING storage_policy = 'tiered'")
        expiry += f", toDateTime(timestamp) + toIntervalDay({int(days)}) TO VOLUME 'cold'"
    client.command(f"ALTER TABLE {table} MODIFY TTL {expiry}")
    logger.info("storage_ready", extra={"table": table, "cold_after_days": days})
    return True


LEGACY_ACCOUNTS = ", ".join(
    f"{name}_{role}" for name in ("eventscope", "vigitara") for role in ("rw", "ro", "ai", "ingest")
)


def provision(client: Client, settings: AdminSettings, slug: str) -> list[str]:
    """Create or update everything that ClickHouse needs for one tenant."""
    own = scoped(settings, slug)
    done = apply_migrations(client, own)
    apply_accounts(client, own)
    apply_storage(client, own)
    return done


def main() -> int:
    configure_logging()
    settings = AdminSettings()
    client = connect(settings)
    done = {DEFAULT: provision(client, settings, DEFAULT)}
    client.command(f"DROP USER IF EXISTS {LEGACY_ACCOUNTS}")  # names of earlier versions
    with connect_postgres(settings) as connection:
        done["postgres"] = migrate_postgres(connection, settings)
    registry = TenantService(Database(settings))
    for slug, tenant in registry.by_slug(fresh=True).items():
        if slug != DEFAULT:
            done[slug] = provision(client, settings, slug)
            if tenant.status == "pending":
                registry.activate(slug)
    logger.info("migrate_done", extra={"applied": done})
    return 0


if __name__ == "__main__":
    sys.exit(main())
