"""Create an administrator. Asks for the password, so it stays out of the shell history.

Usage: python -m app.cli.create_admin EMAIL "DISPLAY NAME"
"""

import getpass
import sys

from pydantic import SecretStr, ValidationError

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.errors import AppError
from app.services.audit import AuditService
from app.services.users import UserCreate, UserService


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    password = getpass.getpass("Password (at least 12 characters): ")
    if password != getpass.getpass("Repeat the password: "):
        print("The passwords do not match.", file=sys.stderr)
        return 1
    settings = get_settings()
    db = Database(settings)
    try:
        data = UserCreate(
            email=argv[0], display_name=argv[1], role="admin", password=SecretStr(password)
        )
        user = UserService(db, settings).create(data)
    except (AppError, ValidationError) as exc:
        print(exc.message if isinstance(exc, AppError) else "The email or name is not valid.",
              file=sys.stderr)  # fmt: skip
        return 1
    AuditService(db).record(
        "user.create", resource=user.email, actor_email="command line", details={"role": "admin"}
    )
    print(f"Created {user.email}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
