"""Sign-in with a directory over LDAP, such as Active Directory or OpenLDAP.

OriSOC looks for the person with an account of its own, and then asks the directory whether the
password is right, by signing in as that person. The password is not stored and not logged.

Only encrypted connections are used. An empty password is refused here, because many directories
answer "yes" to it. References to other servers are not followed.
"""

import logging
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from ldap3 import NONE, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from app.core.errors import AuthenticationError, BadRequestError, UpstreamError
from app.core.postgres import Pool, Postgres
from app.services.credentials import CredentialService
from app.services.sign_in import DirectorySettings, SignInService, SsoSettings
from app.services.sso import SsoResult, SsoService
from app.services.users import StoredUser

logger = logging.getLogger("directory")
CERTS = Path("/certs")
WRONG = "The email or password is wrong."


class DirectoryService:
    def __init__(self, pool: Pool, sign_in: SignInService, sso: SsoService, key: Any, *,
                 connect: Any = None, strict: bool = True) -> None:  # fmt: skip
        self.pool, self.sign_in, self.sso, self._key = pool, sign_in, sso, key
        self._connect = connect or self._open  # for tests
        self.strict = strict

    def _open(self, s: DirectorySettings, user: str, password: str) -> Connection:
        parts = urlsplit(s.address)
        secure = parts.scheme == "ldaps"
        if not secure and not s.start_tls and self.strict:
            raise BadRequestError("The directory needs ldaps:// or StartTLS.")
        ca = CERTS / s.ca_file if s.ca_file else None
        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT,
                  ca_certs_file=str(ca) if ca else None)  # fmt: skip
        server = Server(parts.hostname or "", port=parts.port or (636 if secure else 389), use_ssl=secure,
                        tls=tls, get_info=NONE, connect_timeout=8)  # fmt: skip
        connection = Connection(server, user=user, password=password, authentication=SIMPLE,
                                auto_referrals=False, receive_timeout=10, read_only=True,
                                raise_exceptions=False)  # fmt: skip
        connection.open()
        if s.start_tls and not secure and not connection.start_tls():
            raise UpstreamError("The directory does not offer StartTLS.")
        return connection

    def check(self, tenant: str, login: str, password: str) -> SsoResult:
        """The account of the person, when the directory accepts the password."""
        settings, claims = self._proven(tenant, login, password)
        return self.sso.accept(tenant, settings, claims, ["directory", "password"])

    def link(self, tenant: str, user_id: UUID, login: str, password: str) -> StoredUser:
        settings, claims = self._proven(tenant, login, password)
        return self.sso.connect(tenant, settings, claims, user_id)

    def _proven(self, tenant: str, login: str, password: str) -> tuple[SsoSettings, dict[str, Any]]:
        s = self.sign_in.policy(tenant).directory
        if not s.is_enabled:
            raise BadRequestError("The sign-in with the directory is not turned on.")
        if not password.strip() or not login.strip():
            raise AuthenticationError(WRONG)
        pg = Postgres(self.pool, tenant)
        secret = CredentialService(pg, self._key).value(s.credential)
        if not secret:
            raise BadRequestError("The credential of the directory is missing.")
        try:
            claims = self._ask(s, secret, login, password)
        except (LDAPException, OSError) as exc:
            logger.error("directory_failed", extra={"error": type(exc).__name__})
            raise UpstreamError("The directory does not answer.") from exc
        settings = SsoSettings.model_construct(
            is_enabled=True, issuer=s.address.lower(), groups_claim="groups", roles=s.roles,
            create_users=s.create_users)  # fmt: skip
        return settings, claims

    def _ask(self, s: DirectorySettings, secret: str, login: str, password: str) -> dict[str, Any]:
        own = self._connect(s, s.bind_dn, secret)
        try:
            if not own.bind():
                raise UpstreamError("The directory refused the account of OriSOC.")
            wanted = s.user_filter.replace("{login}", escape_filter_chars(login.strip()))
            own.search(s.base_dn, wanted, search_scope=SUBTREE, size_limit=2, time_limit=10, attributes=[
                s.subject_attribute, s.email_attribute, s.name_attribute, s.group_attribute])  # fmt: skip
            entries = [e for e in own.response or [] if e.get("type") == "searchResEntry"]
        finally:
            own.unbind()
        if len(entries) != 1:  # nobody, or a filter that finds several people
            raise AuthenticationError(WRONG)
        entry, values = entries[0], entries[0]["attributes"]
        person = self._connect(s, entry["dn"], password)
        try:
            if not person.bind():
                raise AuthenticationError(WRONG)
        finally:
            person.unbind()
        subject = _first(values.get(s.subject_attribute))
        if not subject:
            raise UpstreamError(f"The directory does not tell {s.subject_attribute}.")
        groups = values.get(s.group_attribute) or []
        return {"sub": subject, "email": _first(values.get(s.email_attribute)),
                "name": _first(values.get(s.name_attribute)),
                "groups": [str(g) for g in (groups if isinstance(groups, list) else [groups])]}  # fmt: skip


def _first(value: Any) -> str:
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.hex() if isinstance(value, bytes) else str(value or "")
