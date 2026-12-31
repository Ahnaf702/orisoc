"""Get back in when nobody can sign in any more. Needs a shell on the server, and is audited.

Usage: python -m app.cli.sign_in passwords [TENANT]     everybody may use a password again, and
                                                        nobody needs a second factor
       python -m app.cli.sign_in reset EMAIL            remove the second factor of an account and
                                                        end its sessions
"""

import sys

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.errors import AppError, BadRequestError
from app.core.postgres import open_pool
from app.core.tenants import DEFAULT, scoped
from app.services.audit import AuditService
from app.services.factors import FactorService
from app.services.sign_in import AuthPolicyInput, SignInService
from app.services.users import UserService


def main(argv: list[str]) -> int:
    if len(argv) not in (1, 2) or argv[0] not in ("passwords", "reset"):
        print(__doc__, file=sys.stderr)
        return 2
    settings = get_settings()
    db, pool = Database(settings), open_pool(settings, size=2)
    users = UserService(db, settings)
    sign_in = SignInService(pool, users)
    try:
        if argv[0] == "passwords":
            tenant = argv[1] if len(argv) == 2 else DEFAULT
            policy = sign_in.policy(tenant)
            values = policy.model_dump(include=set(AuthPolicyInput.model_fields))
            values |= {"passwords": "everyone", "second_factor": "optional"}
            try:
                sign_in.save_policy(tenant, AuthPolicyInput(**values), "command line")
            except BadRequestError:  # a role of the single sign-on is gone, for example
                values["sso"]["is_enabled"] = False
                sign_in.save_policy(tenant, AuthPolicyInput(**values), "command line")
            text = f"Passwords work again in {tenant}. Check the policy under Admin now."
        elif len(argv) == 2 and (user := users.by_email(argv[1].strip().lower())):
            tenant = user.tenant
            FactorService(pool, settings.credentials_key).remove(tenant, user.id)
            sign_in.end(tenant, user.id)
            text = f"{user.email} can sign in with the password alone."
        else:
            print("There is no account with this email.", file=sys.stderr)
            return 1
        AuditService(Database(scoped(settings, tenant))).record(
            "auth.emergency_command", actor_email="command line", resource=" ".join(argv)
        )
    except AppError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    finally:
        pool.close()
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
