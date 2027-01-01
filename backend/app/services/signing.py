"""Signatures under evidence, with a pair of Ed25519 keys for each tenant.

The private key is encrypted with CREDENTIALS_KEY. Somebody who checks a package needs the public
key from another channel than the package itself, so OriSOC publishes it on its own address, and
people can write it down when it is made. scripts/verify_evidence.py checks without OriSOC.
"""

import base64
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from app.core.errors import NotFoundError
from app.core.postgres import Postgres
from app.services.credentials import CredentialService

FORMAT = "orisoc-evidence-1"


def key_id(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:16]


class SigningService:
    def __init__(self, pg: Postgres, credentials: CredentialService) -> None:
        self.pg, self.credentials = pg, credentials

    @property
    def is_ready(self) -> bool:
        return self.credentials.is_ready

    def _current(self) -> tuple[str, Ed25519PrivateKey]:
        row = self.pg.one("SELECT id, sealed FROM signing_keys WHERE retired_at IS NULL "
                          "ORDER BY created_at DESC LIMIT 1")  # fmt: skip
        if row is None:
            return self.new_key()
        private = base64.b64decode(
            self.credentials.unseal(f"signing:{row['id']}", bytes(row["sealed"]))
        )
        return row["id"], Ed25519PrivateKey.from_private_bytes(private)

    def new_key(self) -> tuple[str, Ed25519PrivateKey]:
        """The old one signs nothing more, and its signatures stay valid."""
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        name = key_id(public)
        secret = base64.b64encode(
            key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        )
        sealed = self.credentials.seal(f"signing:{name}", secret.decode())
        with self.pg.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext('signing ' || current_tenant()))")
            c.execute("UPDATE signing_keys SET retired_at = now() WHERE retired_at IS NULL")
            c.execute("INSERT INTO signing_keys (id, sealed, public_key) VALUES (%s, %s, %s)",
                      [name, sealed, base64.b64encode(public).decode()])  # fmt: skip
        return name, key

    def keys(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT id, public_key, created_at, retired_at FROM signing_keys ORDER BY created_at DESC")]  # fmt: skip

    def key(self, name: str) -> dict[str, Any]:
        found = next((k for k in self.keys() if k["id"] == name), None)
        if found is None:
            raise NotFoundError("This key does not exist.")
        return found

    def manifest(self, files: dict[str, bytes], about: dict[str, Any]) -> dict[str, bytes]:
        """MANIFEST.json names every file with its size and sum, and MANIFEST.sig signs it."""
        name, key = self._current()
        content = {
            "format": FORMAT, "tenant": self.pg.tenant, "signed_at": datetime.now(UTC).isoformat(),
            "key_id": name, **about,
            "files": [{"name": n, "bytes": len(d), "sha256": hashlib.sha256(d).hexdigest()}
                      for n, d in sorted(files.items())],
        }  # fmt: skip
        text = json.dumps(content, indent=1, ensure_ascii=False, default=str).encode() + b"\n"
        return {"MANIFEST.json": text, "MANIFEST.sig": base64.b64encode(key.sign(text)) + b"\n"}
