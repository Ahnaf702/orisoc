"""Passkeys: a sign-in with a key that stays on a device, by WebAuthn.

OriSOC keeps only the public key. The device checks the person with a PIN, a finger or a face, so a
passkey counts as both factors. The key answers only to the address of OriSOC: a copy of the page
at another address gets nothing.
"""

import json
import secrets
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.errors import AuthenticationError, BadRequestError, NotFoundError
from app.core.postgres import Pool, Postgres
from app.services.sso import STATE_MINUTES, hash_state
from app.services.users import StoredUser, User, UserService

MAX_KEYS = 10
WRONG = "This passkey is not known here, or the answer is not valid."


class Passkey(BaseModel):
    id: UUID
    name: str
    created_at: datetime
    last_used: datetime | None


class PasskeyService:
    def __init__(self, pool: Pool, users: UserService, public_url: str) -> None:
        self.pool, self.users = pool, users
        parts = urlsplit(public_url)
        self.origin, self.host = f"{parts.scheme}://{parts.netloc}", parts.hostname or "localhost"

    def _pg(self, tenant: str) -> Postgres:
        return Postgres(self.pool, tenant)

    def _challenge(
        self, tenant: str, purpose: str, user_id: UUID | None = None
    ) -> tuple[str, bytes]:
        state, challenge = f"{tenant}.{secrets.token_urlsafe(32)}", secrets.token_bytes(32)
        self._pg(tenant).run(
            "INSERT INTO login_states (state, nonce, verifier, user_id) VALUES (%s, %s, %s, %s)",
            [hash_state(state), bytes_to_base64url(challenge), purpose, user_id])  # fmt: skip
        return state, challenge

    def _take(self, state: str, purpose: str) -> tuple[str, bytes, UUID | None]:
        """A challenge works once."""
        tenant = state.partition(".")[0]
        row = self._pg(tenant).one(
            "DELETE FROM login_states WHERE state = %s AND verifier = %s "
            f"AND created_at > now() - interval '{STATE_MINUTES} minutes' RETURNING nonce, user_id",
            [hash_state(state), purpose])  # fmt: skip
        if row is None:
            raise AuthenticationError("This took too long. Start again.")
        return tenant, base64url_to_bytes(row["nonce"]), row["user_id"]

    # --- a new key ---

    def keys(self, tenant: str, user_id: UUID) -> list[Passkey]:
        return [Passkey(**r) for r in self._pg(tenant).all(
            "SELECT id, name, created_at, last_used FROM passkeys WHERE user_id = %s ORDER BY created_at",
            [user_id])]  # fmt: skip

    def begin(self, user: User) -> dict[str, Any]:
        known = self._pg(user.tenant).all(
            "SELECT credential FROM passkeys WHERE user_id = %s", [user.id]
        )
        if len(known) >= MAX_KEYS:
            raise BadRequestError(f"An account has at most {MAX_KEYS} passkeys.")
        state, challenge = self._challenge(user.tenant, "passkey-new", user.id)
        options = generate_registration_options(
            rp_id=self.host, rp_name="OriSOC", user_id=user.id.bytes, user_name=user.email,
            user_display_name=user.display_name, challenge=challenge,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential"]))
                                 for r in known],
        )  # fmt: skip
        return {"state": state, "options": json.loads(options_to_json(options))}

    def finish(self, user: User, state: str, name: str, answer: dict[str, Any]) -> Passkey:
        tenant, challenge, user_id = self._take(state, "passkey-new")
        if tenant != user.tenant or user_id != user.id:
            raise AuthenticationError("This belongs to another account.")
        try:
            found = verify_registration_response(
                credential=answer, expected_challenge=challenge, expected_rp_id=self.host,
                expected_origin=self.origin, require_user_verification=True)  # fmt: skip
        except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
            raise BadRequestError("The device sent an answer that is not valid.") from exc
        row = self._pg(tenant).one(
            "INSERT INTO passkeys (user_id, name, credential, public_key, sign_count) VALUES "
            "(%s, %s, %s, %s, %s) RETURNING id, name, created_at, last_used",
            [user.id, name, bytes_to_base64url(found.credential_id),
             bytes_to_base64url(found.credential_public_key), found.sign_count])  # fmt: skip
        return Passkey(**(row or {}))

    def delete(self, user: User, key_id: UUID) -> None:
        if not self._pg(user.tenant).run(
            "DELETE FROM passkeys WHERE id = %s AND user_id = %s", [key_id, user.id]
        ):
            raise NotFoundError("This passkey does not exist.")

    # --- a sign-in ---

    def ask(self, tenant: str) -> dict[str, Any]:
        """No names: the device knows which accounts it has keys for."""
        state, challenge = self._challenge(tenant, "passkey")
        options = generate_authentication_options(
            rp_id=self.host, challenge=challenge, user_verification=UserVerificationRequirement.REQUIRED)  # fmt: skip
        return {"state": state, "options": json.loads(options_to_json(options))}

    def check(self, state: str, answer: dict[str, Any]) -> StoredUser:
        tenant, challenge, _ = self._take(state, "passkey")
        pg = self._pg(tenant)
        row = pg.one("SELECT id, user_id, public_key, sign_count FROM passkeys WHERE credential = %s",
                     [str(answer.get("id", ""))[:2000]])  # fmt: skip
        if row is None:
            raise AuthenticationError(WRONG)
        try:
            found = verify_authentication_response(
                credential=answer, expected_challenge=challenge, expected_rp_id=self.host,
                expected_origin=self.origin, credential_public_key=base64url_to_bytes(row["public_key"]),
                credential_current_sign_count=row["sign_count"], require_user_verification=True)  # fmt: skip
        except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
            raise AuthenticationError(WRONG) from exc
        pg.run("UPDATE passkeys SET sign_count = %s, last_used = now() WHERE id = %s",
               [found.new_sign_count, row["id"]])  # fmt: skip
        user = self.users.by_id(row["user_id"])
        if not user.is_active or user.tenant != tenant:
            raise AuthenticationError("This account is turned off.")
        return user
