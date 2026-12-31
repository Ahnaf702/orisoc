"""Passwords, keys and tokens that administrators type in the console.

They are encrypted with AES-256-GCM before they reach PostgreSQL. The key comes from
CREDENTIALS_KEY, which is neither in the database nor in a backup. Tenant and name are part of the
encryption, so a row that is copied to another tenant or name cannot be opened.

No API returns a value. Only the service that needs one for a connection opens it.
"""

import hashlib
import os
import re
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.core.config import PLACEHOLDER_PREFIX
from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres

NAME = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$"
_NONCE = 12
_VERSION = b"\x01"


class CredentialInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(default="", max_length=200)
    value: SecretStr = Field(min_length=1, max_length=20_000)


class Credential(BaseModel):
    """Everything about a credential, except its value."""

    name: str
    description: str
    updated_by: str
    updated_at: datetime
    used_by: list[str] = []


class CredentialService:
    def __init__(self, pg: Postgres, key: SecretStr) -> None:
        self.pg = pg
        self._key = key.get_secret_value()

    @property
    def is_ready(self) -> bool:
        return len(self._key) >= 32 and not self._key.startswith(PLACEHOLDER_PREFIX)

    def _cipher(self) -> AESGCM:
        if not self.is_ready:
            raise BadRequestError(
                "This server has no CREDENTIALS_KEY yet, so it cannot store passwords. "
                "Run scripts/init-env.sh --update and restart."
            )
        return AESGCM(hashlib.sha256(b"orisoc credentials\0" + self._key.encode()).digest())

    def _bound_to(self, name: str) -> bytes:
        return f"{self.pg.tenant}\0{name}".encode()

    def seal(self, name: str, value: str) -> bytes:
        nonce = os.urandom(_NONCE)
        sealed = self._cipher().encrypt(nonce, value.encode(), self._bound_to(name))
        return _VERSION + nonce + sealed

    def unseal(self, name: str, sealed: bytes) -> str:
        nonce, content = sealed[1 : 1 + _NONCE], sealed[1 + _NONCE :]
        try:
            return self._cipher().decrypt(nonce, content, self._bound_to(name)).decode()
        except InvalidTag as exc:
            raise BadRequestError(
                f"The credential {name} was encrypted with another CREDENTIALS_KEY. Enter it again."
            ) from exc

    def value(self, name: str) -> str | None:
        """The secret itself. Only for code that is about to use it."""
        if not re.match(NAME, name):
            return None
        row = self.pg.one("SELECT sealed FROM credentials WHERE name = %s", [name])
        return self.unseal(name, bytes(row["sealed"])) if row else None

    def all(self) -> list[Credential]:
        rows = self.pg.all(
            "SELECT name, description, updated_by, updated_at FROM credentials ORDER BY lower(name)"
        )
        users = self._users()
        return [Credential(**row, used_by=users.get(row["name"], [])) for row in rows]

    def _users(self) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for row in self.pg.all(
            "SELECT i.name AS owner, s.value AS name FROM inputs i, jsonb_each_text(i.settings) s "
            "WHERE s.key LIKE '%%_file' AND s.value <> '' "
            "UNION ALL SELECT name, credential FROM ai_providers WHERE credential <> '' "
            "UNION ALL SELECT name, credential FROM notification_channels WHERE credential <> ''",
            [],
        ):
            found.setdefault(row["name"], []).append(row["owner"])
        return found

    def save(self, name: str, data: CredentialInput, actor: str) -> Credential:
        if not re.match(NAME, name):
            raise BadRequestError("Use letters, digits, dots, dashes and underscores for the name.")
        self.pg.run(
            "INSERT INTO credentials (name, description, sealed, updated_by) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (tenant, name) DO UPDATE SET description = excluded.description, "
            "sealed = excluded.sealed, updated_by = excluded.updated_by, updated_at = now()",
            [name, data.description, self.seal(name, data.value.get_secret_value()), actor],
        )
        # Inputs start again with the new value.
        self.pg.run(
            "UPDATE inputs SET updated_at = now() WHERE EXISTS (SELECT 1 FROM "
            "jsonb_each_text(settings) s WHERE s.key LIKE '%%_file' AND s.value = %s)", [name],
        )  # fmt: skip
        return next(c for c in self.all() if c.name == name)

    def delete(self, name: str) -> None:
        if users := self._users().get(name):
            raise ConflictError(f"This credential is used by {', '.join(users)}.")
        if not self.pg.run("DELETE FROM credentials WHERE name = %s", [name]):
            raise NotFoundError("This credential does not exist.")
