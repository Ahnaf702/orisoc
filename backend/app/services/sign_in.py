"""Who may sign in and how: the policy of a tenant, sessions, and tokens for other systems.

Without a stored policy everything works as before: a password is enough, and a session lasts as
long as the settings of the server say. Sessions are rows, so an administrator can see and end them.
"""

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from cryptography.x509 import load_pem_x509_certificate
from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.core.errors import (
    AuthenticationError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)
from app.core.postgres import Pool, Postgres
from app.services.access import AccessService, engagement_end
from app.services.users import PERMISSIONS, Email, Permission, Role, StoredUser, User, UserService

# Whoever has one of these can change what others see, or what OriSOC does.
PRIVILEGED: frozenset[Permission] = frozenset({
    "users:manage", "tenants:manage", "detections:write", "response:approve", "ai:manage",
    "sources:write", "intel:write", "schemas:write",
})  # fmt: skip
# Decisions that a person has to make. No token gets these.
ONLY_PEOPLE: frozenset[Permission] = frozenset(
    {
        "users:manage",
        "tenants:manage",
        "response:approve",
        "ai:manage",
        "compliance:approve",
        "reports:approve",
        "boards:publish",
        "restricted:read",
    }
)
TOKEN_PREFIX = "orik_"  # noqa: S105  # how a token begins, not a token
CACHE_SECONDS = 5.0
SEEN_SECONDS = 60
Group = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]


class GroupRole(BaseModel):
    model_config = ConfigDict(extra="forbid")
    group: Group
    role: Role


class SsoSettings(BaseModel):
    """A provider that speaks OpenID Connect."""

    model_config = ConfigDict(extra="forbid")
    is_enabled: bool = False
    name: str = Field(default="Company sign-in", min_length=1, max_length=60)
    issuer: str = Field(default="", max_length=500)
    client_id: str = Field(default="", max_length=300)
    credential: str = Field(default="", max_length=100)  # the client secret, a name in credentials
    scopes: str = Field(default="openid email profile", max_length=300)
    groups_claim: str = Field(default="groups", max_length=100)
    # The first group that a person has decides. Without any, nobody gets in.
    roles: list[GroupRole] = Field(default_factory=list, max_length=100)
    create_users: bool = False
    # Values of the claims "amr" or "acr" that mean: the provider asked for a second factor.
    second_factor_values: list[str] = Field(default_factory=lambda: ["mfa"], max_length=20)

    @field_validator("issuer")
    @classmethod
    def _issuer(cls, value: str) -> str:
        value = value.strip()
        if value and not value.startswith(("https://", "http://")):
            raise ValueError("starts with https://")
        return value


class DirectorySettings(BaseModel):
    """A directory that is asked over LDAP."""

    model_config = ConfigDict(extra="forbid")
    is_enabled: bool = False
    name: str = Field(default="Company directory", min_length=1, max_length=60)
    address: str = Field(
        default="", max_length=300, pattern=r"^(ldaps?://[A-Za-z0-9.-]+(:\d{1,5})?)?$"
    )
    start_tls: bool = False  # for ldap://
    ca_file: str = Field(
        default="", max_length=100, pattern=r"^([A-Za-z0-9][A-Za-z0-9_.-]*)?$"
    )  # in certs/
    bind_dn: str = Field(default="", max_length=500)  # an account that may only read
    credential: str = Field(default="", max_length=100)
    base_dn: str = Field(default="", max_length=500)
    user_filter: str = Field(default="(&(objectClass=person)(mail={login}))", max_length=500)
    subject_attribute: str = Field(default="entryUUID", pattern=r"^[A-Za-z][A-Za-z0-9-]{0,60}$")
    email_attribute: str = Field(default="mail", pattern=r"^[A-Za-z][A-Za-z0-9-]{0,60}$")
    name_attribute: str = Field(default="cn", pattern=r"^[A-Za-z][A-Za-z0-9-]{0,60}$")
    group_attribute: str = Field(default="memberOf", pattern=r"^[A-Za-z][A-Za-z0-9-]{0,60}$")
    roles: list[GroupRole] = Field(default_factory=list, max_length=100)
    create_users: bool = False

    @field_validator("user_filter")
    @classmethod
    def _filter(cls, value: str) -> str:
        if value.count("{login}") < 1 or value.count("(") != value.count(")"):
            raise ValueError("needs {login}, and a closing bracket for each one that opens")
        return value


class SamlSettings(BaseModel):
    """An identity provider that speaks SAML 2.0."""

    model_config = ConfigDict(extra="forbid")
    is_enabled: bool = False
    name: str = Field(default="Company sign-in", min_length=1, max_length=60)
    entity_id: str = Field(default="", max_length=500)  # as the provider names itself
    sign_in_url: str = Field(default="", max_length=1000, pattern=r"^(https://[^\s\"<>]+)?$")
    certificate: str = Field(default="", max_length=20_000)  # PEM. Public, and the anchor of trust
    email_attribute: str = Field(default="email", max_length=300)
    name_attribute: str = Field(default="displayName", max_length=300)
    groups_attribute: str = Field(default="groups", max_length=300)
    second_factor_contexts: list[str] = Field(default_factory=list, max_length=20)
    roles: list[GroupRole] = Field(default_factory=list, max_length=100)
    create_users: bool = False

    @field_validator("certificate")
    @classmethod
    def _certificate(cls, value: str) -> str:
        if value.strip():
            try:
                load_pem_x509_certificate(value.strip().encode())
            except ValueError as exc:
                raise ValueError("is not a certificate in PEM format") from exc
        return value


class AuthPolicyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    second_factor: Literal["optional", "privileged", "everyone"] = "optional"
    passwords: Literal["everyone", "emergency"] = "everyone"
    emergency_accounts: list[Email] = Field(default_factory=list, max_length=10)
    idle_minutes: int = Field(default=0, ge=0, le=1440)  # 0: only the length of the session counts
    # Changes of accounts, policies and approvals need a proof of identity that is this fresh.
    proof_minutes: int = Field(default=0, ge=0, le=480)
    sso: SsoSettings = Field(default_factory=SsoSettings)
    directory: DirectorySettings = Field(default_factory=DirectorySettings)
    saml: SamlSettings = Field(default_factory=SamlSettings)


class AuthPolicy(AuthPolicyInput):
    updated_by: str = ""
    updated_at: datetime | None = None


class SessionInfo(BaseModel):
    id: str
    user_id: UUID
    method: str
    factors: list[str]
    ip: str
    agent: str
    created_at: datetime
    last_seen: datetime
    expires_at: datetime
    is_current: bool = False


class TokenInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: str = Field(default="", max_length=254)  # who answers for it. Empty: who makes it
    purpose: str = Field(default="", max_length=300)
    name: Annotated[
        str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][\w .-]{1,59}$")
    ]
    permissions: list[Permission] = Field(min_length=1, max_length=len(PERMISSIONS))
    days: int = Field(default=90, ge=1, le=730)


class ApiToken(BaseModel):
    id: UUID
    name: str
    permissions: list[str]
    created_by: str
    created_at: datetime
    expires_at: datetime
    last_used: datetime | None
    revoked_at: datetime | None
    owner: str = ""
    purpose: str = ""
    reviewed_at: datetime | None = None


@dataclass(frozen=True)
class SignedIn:
    """The answer to: who is this, and what may they do right now?"""

    user: User
    permissions: frozenset[Permission]
    session: str = ""
    method: str = "password"
    factors: tuple[str, ...] = ()
    proven_at: datetime | None = None
    must_enroll: bool = False  # nothing else is allowed before a second factor is set up
    proof_minutes: int = 0
    elevated_until: datetime | None = None  # until when some of the rights count

    def needs_proof(self) -> bool:
        if not self.proof_minutes or self.method == "token":
            return False
        limit = datetime.now(UTC) - timedelta(minutes=self.proof_minutes)
        return self.proven_at is None or self.proven_at < limit


@dataclass
class _Cache:
    policies: dict[str, tuple[float, AuthPolicy]] = field(default_factory=dict)
    sessions: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    tokens: dict[str, tuple[float, SignedIn]] = field(default_factory=dict)
    rights: dict[tuple[UUID, str], tuple[float, frozenset[Permission], datetime | None]] = field(
        default_factory=dict
    )


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class SignInService:
    def __init__(self, pool: Pool, users: UserService) -> None:
        self.pool = pool
        self.users = users
        self._cache = _Cache()
        self._lock = threading.Lock()

    def _pg(self, tenant: str) -> Postgres:
        return Postgres(self.pool, tenant)

    def forget(self) -> None:
        self._cache = _Cache()

    # --- policy ---

    def policy(self, tenant: str, *, fresh: bool = False) -> AuthPolicy:
        cached = self._cache.policies.get(tenant)
        if cached and not fresh and time.monotonic() - cached[0] < CACHE_SECONDS:
            return cached[1]
        row = self._pg(tenant).one("SELECT settings, updated_by, updated_at FROM auth_policy")
        found = AuthPolicy()
        if row:
            known = {k: v for k, v in row["settings"].items() if k in AuthPolicyInput.model_fields}
            found = AuthPolicy(**known, updated_by=row["updated_by"], updated_at=row["updated_at"])
        self._cache.policies[tenant] = (time.monotonic(), found)
        return found

    def save_policy(self, tenant: str, data: AuthPolicyInput, actor: str) -> AuthPolicy:
        self._check(tenant, data)
        self._pg(tenant).run(
            "INSERT INTO auth_policy (settings, updated_by) VALUES (%s, %s) ON CONFLICT (tenant) "
            "DO UPDATE SET settings = excluded.settings, updated_by = excluded.updated_by, "
            "updated_at = now()", [Json(data.model_dump()), actor],
        )  # fmt: skip
        self.forget()
        return self.policy(tenant, fresh=True)

    def _check(self, tenant: str, data: AuthPolicyInput) -> None:
        """Nobody may lock everybody out."""
        sso = data.sso
        if sso.is_enabled and not (sso.issuer and sso.client_id and sso.roles):
            raise BadRequestError("Single sign-on needs an issuer, a client id and a role.")
        ldap, saml = data.directory, data.saml
        if ldap.is_enabled and not (ldap.address and ldap.bind_dn and ldap.credential and ldap.base_dn
                                    and ldap.roles):  # fmt: skip
            raise BadRequestError("The directory needs an address, an account, a base and a role.")
        if saml.is_enabled and not (
            saml.entity_id and saml.sign_in_url and saml.certificate and saml.roles
        ):
            raise BadRequestError(
                "SAML needs the id, the address and the certificate of the provider, and a role."
            )
        for item in [*sso.roles, *ldap.roles, *saml.roles]:
            self.users.check_role(item.role, tenant)
        if data.passwords == "emergency":
            if not (sso.is_enabled or saml.is_enabled or ldap.is_enabled):
                raise BadRequestError("Turn on single sign-on before you limit passwords.")
            admins = {u.email for u in self.users.all(tenant) if u.role == "admin" and u.is_active}
            if not admins & set(data.emergency_accounts):
                raise BadRequestError(
                    "Name at least one active administrator as an emergency account. Without one, "
                    "a failure of the identity provider would lock everybody out."
                )

    def allows_password(self, user: StoredUser) -> bool:
        policy = self.policy(user.tenant)
        return policy.passwords == "everyone" or user.email in policy.emergency_accounts

    def is_emergency(self, user: StoredUser) -> bool:
        return self.policy(user.tenant).passwords == "emergency"

    def needs_factor(self, user: User, permissions: frozenset[Permission]) -> bool:
        rule = self.policy(user.tenant).second_factor
        return rule == "everyone" or (rule == "privileged" and bool(permissions & PRIVILEGED))

    # --- sessions ---

    def start(
        self, user: StoredUser, *, method: str, factors: list[str], ip: str = "", agent: str = ""
    ) -> tuple[str, datetime]:
        session = uuid4().hex
        token, expires = self.users.issue_token(user, session=session)
        self._pg(user.tenant).run(
            "INSERT INTO sessions (id, user_id, method, factors, ip, agent, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [session, user.id, method, factors, ip, agent[:200], expires],
        )
        return token, expires

    def _session(self, session: str, tenant: str, idle_minutes: int) -> dict[str, Any]:
        cached = self._cache.sessions.get(session)
        if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
            return cached[1]
        pg = self._pg(tenant)
        row = pg.one(
            "SELECT method, factors, proven_at, last_seen, "
            "ended_at IS NOT NULL OR expires_at < now() AS is_over, "
            "%(idle)s > 0 AND last_seen < now() - make_interval(mins => %(idle)s) AS is_idle, "
            "last_seen < now() - make_interval(secs => %(seen)s) AS is_old "
            "FROM sessions WHERE id = %(id)s",
            {"id": session, "idle": idle_minutes, "seen": SEEN_SECONDS},
        )
        if row is None or row["is_over"]:
            raise AuthenticationError("Your session has ended. Sign in again.")
        if row["is_idle"]:
            pg.run("UPDATE sessions SET ended_at = now() WHERE id = %s", [session])
            raise AuthenticationError("You were away for too long. Sign in again.")
        if row["is_old"]:
            pg.run("UPDATE sessions SET last_seen = now() WHERE id = %s", [session])
        found = dict(row)
        if len(self._cache.sessions) > 5000:
            self._cache.sessions.clear()
        self._cache.sessions[session] = (time.monotonic(), found)
        return found

    def _rights(self, user: User) -> tuple[frozenset[Permission], datetime | None]:
        """Those of the role, and more for a time when somebody approved it. An auditor has the
        rights of the role only while an engagement runs."""
        cached = self._cache.rights.get((user.id, user.role))
        if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
            return cached[1], cached[2]
        pg = self._pg(user.tenant)
        more, until = AccessService(pg).active(user.id)
        permissions = self.users.permissions(user) | more
        if user.role == "auditor":
            until = engagement_end(pg, user.email)
            permissions = permissions if until else frozenset()
        self._cache.rights[user.id, user.role] = (time.monotonic(), permissions, until)
        return permissions, until

    def check(self, token: str) -> SignedIn:
        if token.startswith(TOKEN_PREFIX):
            return self._check_token(token)
        user, session = self.users.authenticate_session(token)
        policy = self.policy(user.tenant)
        permissions, elevated_until = self._rights(user)
        state: dict[str, Any] = {"method": "password", "factors": [], "proven_at": None}
        if session:  # a token of version 0.4 has none, and ends within a day
            state = self._session(session, user.tenant, policy.idle_minutes)
        factors = tuple(state["factors"])
        return SignedIn(
            user=user, permissions=permissions, session=session, method=state["method"],
            factors=factors, proven_at=state["proven_at"], proof_minutes=policy.proof_minutes,
            must_enroll="second" not in factors and self.needs_factor(user, permissions),
            elevated_until=elevated_until,
        )  # fmt: skip

    def proven(self, who: SignedIn, *, second: bool = False) -> None:
        factors = sorted({*who.factors, *(["second"] if second else [])})
        self._pg(who.user.tenant).run(
            "UPDATE sessions SET proven_at = now(), factors = %s WHERE id = %s",
            [factors, who.session],
        )
        self._cache.sessions.pop(who.session, None)

    def sessions(self, tenant: str, user_id: UUID, current: str = "") -> list[SessionInfo]:
        rows = self._pg(tenant).all(
            "SELECT id, user_id, method, factors, ip, agent, created_at, last_seen, expires_at "
            "FROM sessions WHERE user_id = %s AND ended_at IS NULL AND expires_at > now() "
            "ORDER BY last_seen DESC LIMIT 100", [user_id],
        )  # fmt: skip
        return [SessionInfo(**r, is_current=r["id"] == current) for r in rows]

    def end(self, tenant: str, user_id: UUID, session: str = "", *, keep: str = "") -> int:
        """One session, or all of this person except one."""
        count = self._pg(tenant).run(
            "UPDATE sessions SET ended_at = now() WHERE user_id = %(user)s AND ended_at IS NULL "
            "AND (%(id)s = '' OR id = %(id)s) AND id <> %(keep)s",
            {"user": user_id, "id": session, "keep": keep},
        )
        self._cache.sessions.clear()
        return count

    def last_sign_ins(self, tenant: str) -> dict[UUID, datetime]:
        rows = self._pg(tenant).all(
            "SELECT user_id, max(last_seen) AS at FROM sessions GROUP BY user_id"
        )
        return {r["user_id"]: r["at"] for r in rows}

    def with_factor(self, tenant: str) -> set[UUID]:
        rows = self._pg(tenant).all(
            "SELECT user_id FROM user_factors WHERE confirmed_at IS NOT NULL"
        )
        return {r["user_id"] for r in rows}

    def clean_up(self, tenant: str) -> None:
        pg = self._pg(tenant)
        pg.run("DELETE FROM sessions WHERE expires_at < now() - interval '30 days'")
        pg.run("DELETE FROM login_states WHERE created_at < now() - interval '1 hour'")

    # --- tokens for other systems ---

    def create_token(
        self, tenant: str, data: TokenInput, actor: User, granted_by: frozenset[Permission]
    ) -> tuple[ApiToken, str]:
        """The value is shown once. Only its hash is stored."""
        wanted = frozenset(data.permissions)
        if missing := sorted(wanted - granted_by):
            raise ForbiddenError(f"You do not have the right {missing[0]} yourself.")
        if human := sorted(wanted & ONLY_PEOPLE):
            raise BadRequestError(f"{human[0]} is a decision for people, so no token can have it.")
        value = f"{TOKEN_PREFIX}{tenant}.{secrets.token_urlsafe(32)}"
        row = self._pg(tenant).one(
            "INSERT INTO api_tokens (name, hash, permissions, created_by, expires_at, owner, purpose) "
            "VALUES (%s, %s, %s, %s, now() + make_interval(days => %s), %s, %s) RETURNING id, name, "
            "permissions, created_by, created_at, expires_at, last_used, revoked_at, owner, purpose, "
            "reviewed_at",
            [
                data.name,
                _digest(value),
                sorted(wanted),
                actor.email,
                data.days,
                data.owner or actor.email,
                data.purpose,
            ],
        )
        if row is None:
            raise ConflictError("The token could not be stored.")
        return ApiToken(**row), value

    def tokens(self, tenant: str) -> list[ApiToken]:
        rows = self._pg(tenant).all(
            "SELECT id, name, permissions, created_by, created_at, expires_at, last_used, "
            "revoked_at, owner, purpose, reviewed_at FROM api_tokens ORDER BY revoked_at IS NOT NULL, lower(name)"
        )
        return [ApiToken(**r) for r in rows]

    def revoke_token(self, tenant: str, token_id: UUID) -> str:
        row = self._pg(tenant).one(
            "UPDATE api_tokens SET revoked_at = coalesce(revoked_at, now()), "
            "name = CASE WHEN revoked_at IS NULL THEN name || ' (revoked ' || "
            "to_char(now(), 'YYYY-MM-DD HH24:MI:SS') || ')' ELSE name END "
            "WHERE id = %s RETURNING name", [token_id],
        )  # fmt: skip
        if row is None:
            raise NotFoundError("This token does not exist.")
        self._cache.tokens.clear()
        return str(row["name"])

    def _check_token(self, token: str) -> SignedIn:
        digest = _digest(token)
        cached = self._cache.tokens.get(digest)
        if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
            return cached[1]
        refused = AuthenticationError("This token is wrong, has expired or was revoked.")
        tenant = token.removeprefix(TOKEN_PREFIX).partition(".")[0]
        row = self._pg(tenant).one(
            "UPDATE api_tokens SET last_used = now() WHERE hash = %s AND revoked_at IS NULL "
            "AND expires_at > now() RETURNING id, name, permissions, created_at", [digest],
        )  # fmt: skip
        if row is None:
            raise refused
        user = User(
            id=row["id"], email=f"token:{row['name']}", display_name=row["name"], role="token",
            tenant=tenant, is_active=True, created_at=row["created_at"],
            updated_at=row["created_at"],
        )  # fmt: skip
        known = frozenset(p for p in PERMISSIONS if p in row["permissions"]) - ONLY_PEOPLE
        found = SignedIn(user=user, permissions=known, method="token", factors=("token",))
        self._cache.tokens[digest] = (time.monotonic(), found)
        return found
