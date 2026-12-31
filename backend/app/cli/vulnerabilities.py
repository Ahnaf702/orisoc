"""Read lists of vulnerabilities from files, for a server without a connection to the internet.

Usage: python -m app.cli.vulnerabilities FILE [FILE ...]

A file is JSON, also packed with gzip: a page or a yearly file of the National Vulnerability
Database in its format 2.0, or the list of known exploited vulnerabilities. Then the installed
software of every tenant is compared with it.
"""

import sys
from pathlib import Path

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.postgres import Postgres, open_pool
from app.core.tenants import DEFAULT, TenantService
from app.siem.vulnerabilities import VulnerabilityService


def main(argv: list[str]) -> int:
    if not argv or argv[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    settings = get_settings()
    control, pool = Database(settings), open_pool(settings, size=2)
    try:
        lists = VulnerabilityService(Postgres(pool, DEFAULT), settings)
        for name in argv:
            count = lists.import_file(Path(name).read_bytes(), Path(name).name)
            print(f"{name}: {count} records")
        for tenant in TenantService(control).active():
            found = VulnerabilityService(Postgres(pool, tenant.slug), settings).match()
            print(f"{tenant.slug}: {found['open']} open, {found['new']} of them new, "
                  f"{found['closed']} closed, {found['without_version']} programs without a "
                  "version")  # fmt: skip
    except (AppError, OSError) as exc:
        print(f"Not read: {exc}", file=sys.stderr)
        return 1
    finally:
        control.close()
        pool.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
