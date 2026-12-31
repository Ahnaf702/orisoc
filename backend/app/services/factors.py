"""The second factor of an account: codes that an authenticator app shows (RFC 6238).

The secret is encrypted with CREDENTIALS_KEY. A code works once, and so does each recovery code.
"""

import hmac
import re
import secrets
import time
from hashlib import sha256
from urllib.parse import quote
from uuid import UUID

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.hotp import HOTP
from pydantic import BaseModel, SecretStr

from app.core.errors import BadRequestError, ConflictError
from app.core.postgres import Pool, Postgres
from app.services.credentials import CredentialService

STEP = 30
DRIFT = 1  # steps before and after, for clocks that are a little wrong
RECOVERY_CODES = 10
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # without characters that look alike


class Enrollment(BaseModel):
    secret: str
    uri: str


class FactorState(BaseModel):
    is_on: bool
    recovery_left: int = 0


def code_at(secret: bytes, step: int) -> str:
    # SHA-1 is what authenticator apps support. As HMAC it is not affected by collisions.
    return HOTP(secret, 6, SHA1()).generate(step).decode()  # noqa: S303


def _hash(code: str) -> str:
    return sha256(b"orisoc recovery\0" + re.sub(r"[\s-]", "", code).upper().encode()).hexdigest()


class FactorService:
    def __init__(self, pool: Pool, key: SecretStr) -> None:
        self.pool = pool
        self._key = key

    def _open(self, tenant: str) -> tuple[Postgres, CredentialService]:
        pg = Postgres(self.pool, tenant)
        return pg, CredentialService(pg, self._key)

    @staticmethod
    def _name(user_id: UUID) -> str:
        return f"second-factor.{user_id}"  # part of the encryption: no other account can use it

    def state(self, tenant: str, user_id: UUID) -> FactorState:
        pg, _ = self._open(tenant)
        row = pg.one(
            "SELECT cardinality(recovery) AS n FROM user_factors WHERE user_id = %s "
            "AND confirmed_at IS NOT NULL", [user_id],
        )  # fmt: skip
        return FactorState(is_on=bool(row), recovery_left=row["n"] if row else 0)

    def begin(self, tenant: str, user_id: UUID, email: str) -> Enrollment:
        """A new secret. It counts only after confirm() has seen a code made with it."""
        import base64

        pg, box = self._open(tenant)
        secret = secrets.token_bytes(20)
        text = base64.b32encode(secret).decode()
        written = pg.run(
            "INSERT INTO user_factors (user_id, sealed) VALUES (%s, %s) "
            "ON CONFLICT (tenant, user_id) DO UPDATE SET sealed = excluded.sealed, "
            "last_step = 0, created_at = now() WHERE user_factors.confirmed_at IS NULL",
            [user_id, box.seal(self._name(user_id), text)],
        )
        if not written:
            raise ConflictError("A second factor is set up already. Remove it first.")
        uri = (
            f"otpauth://totp/{quote('OriSOC:' + email)}?secret={text}&issuer=OriSOC"
            f"&algorithm=SHA1&digits=6&period={STEP}"
        )
        return Enrollment(secret=text, uri=uri)

    def confirm(self, tenant: str, user_id: UUID, code: str) -> list[str]:
        """Turns it on, and returns the recovery codes. They are shown once."""
        if not self._check_code(tenant, user_id, code, confirmed=False):
            raise BadRequestError("This code is not right. Check the clock of your phone.")
        codes = [
            "-".join("".join(secrets.choice(_ALPHABET) for _ in range(5)) for _ in range(2))
            for _ in range(RECOVERY_CODES)
        ]
        pg, _ = self._open(tenant)
        pg.run(
            "UPDATE user_factors SET confirmed_at = now(), recovery = %s WHERE user_id = %s",
            [[_hash(c) for c in codes], user_id],
        )
        return codes

    def check(self, tenant: str, user_id: UUID, code: str) -> str:
        """ "code", "recovery", or nothing when it is wrong."""
        if self._check_code(tenant, user_id, code, confirmed=True):
            return "code"
        pg, _ = self._open(tenant)
        used = pg.run(
            "UPDATE user_factors SET recovery = array_remove(recovery, %(hash)s) "
            "WHERE user_id = %(user)s AND confirmed_at IS NOT NULL AND %(hash)s = ANY(recovery)",
            {"hash": _hash(code), "user": user_id},
        )
        return "recovery" if used else ""

    def _check_code(self, tenant: str, user_id: UUID, code: str, *, confirmed: bool) -> bool:
        import base64

        digits = re.sub(r"\s", "", code)
        if not re.fullmatch(r"\d{6}", digits):
            return False
        pg, box = self._open(tenant)
        row = pg.one(
            "SELECT sealed, last_step FROM user_factors WHERE user_id = %s "
            "AND (confirmed_at IS NOT NULL) = %s", [user_id, confirmed],
        )  # fmt: skip
        if row is None:
            return False
        secret = base64.b32decode(box.unseal(self._name(user_id), bytes(row["sealed"])))
        now = int(time.time()) // STEP
        for step in range(now - DRIFT, now + DRIFT + 1):
            if step > row["last_step"] and hmac.compare_digest(code_at(secret, step), digits):
                # Two requests with one code: only the first changes the row.
                return bool(pg.run(
                    "UPDATE user_factors SET last_step = %s WHERE user_id = %s AND last_step < %s",
                    [step, user_id, step],
                ))  # fmt: skip
        return False

    def remove(self, tenant: str, user_id: UUID) -> bool:
        pg, _ = self._open(tenant)
        return bool(pg.run("DELETE FROM user_factors WHERE user_id = %s", [user_id]))
