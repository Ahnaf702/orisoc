"""Create an administrator. Asks for the password, so it stays out of the shell history.

Usage: python -m app.cli.create_admin EMAIL "DISPLAY NAME" [--if-missing]

Without a terminal, the password is the first line of the standard input. With --if-missing it
is not an error when the account exists; nothing is changed then.
"""

import getpass
import sys

from pydantic import SecretStr, ValidationError

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.errors import AppError, ConflictError
from app.services.audit import AuditService
from app.services.users import UserCreate, UserService


def _password() -> str | None:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    password = getpass.getpass("Password (at least 12 characters): ")
    if password != getpass.getpass("Repeat the password: "):
        print("The passwords do not match.", file=sys.stderr)
        return None
    return password


def main(argv: list[str]) -> int:
    if_missing = "--if-missing" in argv
    argv = [a for a in argv if a != "--if-missing"]
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    password = _password()
    if password is None:
        return 1
    settings = get_settings()
    db = Database(settings)
    try:
        data = UserCreate(
            email=argv[0], display_name=argv[1], role="admin", password=SecretStr(password)
        )
        user = UserService(db, settings).create(data)
    except ConflictError as exc:
        print(exc.message, file=sys.stderr)
        return 0 if if_missing else 1
    except (AppError, ValidationError) as exc:
        print(exc.message if isinstance(exc, AppError) else
              "Use a valid email address, a name, and a password of at least 12 characters.",
              file=sys.stderr)  # fmt: skip
        return 1
    AuditService(db).record(
        "user.create", resource=user.email, actor_email="command line", details={"role": "admin"}
    )
    print(f"Created {user.email}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
