"""Manage tenants from the server.

Usage: python -m app.cli.tenants list
       python -m app.cli.tenants add SLUG "Name" [--eps 500]
       python -m app.cli.tenants remove SLUG --delete-all-data

It needs the administrator accounts, so it runs in the migration container.
"""

import argparse
import logging
import sys

from psycopg import sql

from app.cli.migrate import connect, connect_postgres, provision
from app.core.clickhouse import Database
from app.core.config import AdminSettings
from app.core.errors import AppError
from app.core.logging import configure_logging
from app.core.tenants import DEFAULT, TenantInput, TenantService, scoped

logger = logging.getLogger("tenants")


def remove(settings: AdminSettings, registry: TenantService, slug: str) -> None:
    if slug == DEFAULT:
        raise SystemExit("The first tenant cannot be removed.")
    registry.get(slug)
    own = scoped(settings, slug)
    registry.mark_removed(slug, "command line")
    client = connect(settings)
    for database in (own.analytics_db, own.app_db):
        client.command(f"DROP DATABASE IF EXISTS {database} SYNC")
    accounts = (own.clickhouse_rw_user, own.clickhouse_ro_user, own.clickhouse_ai_user,
                own.clickhouse_ingest_user)  # fmt: skip
    client.command(f"DROP USER IF EXISTS {', '.join(accounts)}")
    for account in accounts:
        client.command(f"DROP SETTINGS PROFILE IF EXISTS {account}_profile")
        client.command(f"DROP QUOTA IF EXISTS {account}_quota")
    with connect_postgres(settings) as connection:
        # The owner may bypass the append-only trigger, and only here.
        connection.execute("ALTER TABLE response_audit DISABLE TRIGGER append_only")
        connection.execute("SELECT set_config('app.tenant', %s, true)", [slug])
        tables = connection.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
            "AND tablename <> 'schema_migrations'"
        ).fetchall()
        for (table,) in tables:
            connection.execute(
                sql.SQL("DELETE FROM {} WHERE tenant = %s").format(sql.Identifier(table)), [slug]
            )
        connection.execute("ALTER TABLE response_audit ENABLE TRIGGER append_only")
    # Users stay in the audit log, but their accounts stop working.
    from app.services.users import disable_tenant_users

    disable_tenant_users(registry.db, slug)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="tenants")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    add = commands.add_parser("add")
    add.add_argument("slug")
    add.add_argument("name")
    add.add_argument("--eps", type=int, default=0)
    drop = commands.add_parser("remove")
    drop.add_argument("slug")
    drop.add_argument("--delete-all-data", action="store_true", required=True)
    args = parser.parse_args(argv)
    configure_logging("WARNING")
    settings = AdminSettings()
    registry = TenantService(Database(settings))
    try:
        if args.command == "add":
            known = registry.by_slug(fresh=True).get(args.slug)
            if known is None:
                registry.register(
                    TenantInput(slug=args.slug, name=args.name, eps_limit=args.eps), "command line"
                )
            provision(connect(settings), settings, args.slug)
            registry.activate(args.slug)
        elif args.command == "remove":
            remove(settings, registry, args.slug)
    except (AppError, ValueError) as exc:
        print(getattr(exc, "message", exc), file=sys.stderr)
        return 1
    for tenant in registry.by_slug(fresh=True).values():
        print(f"{tenant.slug:20} {tenant.status:10} {tenant.eps_limit or 'no limit':>10}  "
              f"{tenant.name}")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
