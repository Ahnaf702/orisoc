"""Users, passwords, sessions and roles."""

import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, get_args
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from pydantic import BaseModel, ConfigDict, SecretStr, StringConstraints

from app.core.clickhouse import Database
from app.core.config import Settings
from app.core.errors import (
    AuthenticationError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)
from app.core.tenants import DEFAULT

Role = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{1,39}$")]
Permission = Literal[
    "dashboards:read", "views:write", "events:read", "exports:read", "assistant:use",
    "ingest:write", "schemas:read", "schemas:write", "users:manage", "audit:read",
    "soc:read", "logs:read", "alerts:read", "alerts:write", "detections:read", "detections:write",
    "intel:read", "intel:write", "sources:read", "sources:write",
    "cases:read", "cases:write", "assets:read", "assets:write", "behavior:read",
    "response:read", "response:request", "response:approve", "reports:read", "reports:write",
    "tenants:manage", "ai:manage", "audit:evidence",
    "compliance:read", "compliance:write", "compliance:approve", "audits:read", "audits:write",
    "reports:author", "reports:approve", "reports:share", "boards:publish", "restricted:read", "mcp:use",
]  # fmt: skip
PERMISSIONS: tuple[Permission, ...] = get_args(Permission)

_VIEWER: frozenset[Permission] = frozenset(
    {"dashboards:read", "views:write", "soc:read", "reports:read"}
)
_ANALYST: frozenset[Permission] = _VIEWER | {
    "events:read", "exports:read", "assistant:use", "ingest:write", "schemas:read",
    "logs:read", "alerts:read", "alerts:write", "detections:read", "intel:read", "sources:read",
    "cases:read", "cases:write", "assets:read", "assets:write", "behavior:read",
    "response:read", "response:request", "compliance:read", "mcp:use",
}  # fmt: skip
# "restricted:read" opens referrals about fraud, money laundering and personnel. No built-in role has it, also
# not the administrator: an own role has to name it, and the audit log shows who gave it to whom.
# "tenants:manage" is not here: only administrators of the first tenant have it.
ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    # Works only while an engagement names the person: app/siem/assurance.py.
    "auditor": frozenset({"audit:evidence"}),
    "viewer": _VIEWER,
    "analyst": _ANALYST,
    "admin": _ANALYST
    | {
        "schemas:write",
        "users:manage",
        "audit:read",
        "detections:write",
        "intel:write",
        "sources:write",
        "response:approve",
        "reports:write",
        "ai:manage",
        "audit:evidence",
        "compliance:write",
        "compliance:approve",
        "audits:read",
        "audits:write",
        "reports:author",
        "reports:approve",
        "reports:share",
        "boards:publish",
    },
}

Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    ),
]  # fmt: skip
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
MIN_PASSWORD = 12
ALGORITHM = "HS256"
ISSUER = "orisoc"


class User(BaseModel):
    id: UUID
    email: str
    display_name: str
    role: Role
    tenant: str = DEFAULT
    is_active: bool
    created_at: datetime
    updated_at: datetime


class StoredUser(User):
    password_hash: str
    token_version: int

    def public(self) -> User:
        return User(**self.model_dump(exclude={"password_hash", "token_version"}))


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Email
    display_name: Name
    role: Role
    password: SecretStr


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: Name | None = None
    role: Role | None = None
    is_active: bool | None = None
    password: SecretStr | None = None


_COLUMNS = ["id", "email", "display_name", "password_hash", "role", "tenant", "is_active",
            "token_version",
            "created_at", "updated_at", "version"]  # fmt: skip

DEMO_USERS: tuple[tuple[str, str, str], ...] = (
    ("admin@example.com", "Demo Admin", "admin"),
    ("analyst@example.com", "Demo Analyst", "analyst"),
    ("viewer@example.com", "Demo Viewer", "viewer"),
)


def people_of(db: Database, tenant: str) -> list[User]:
    """The accounts of a tenant, for a service that signs nobody in."""
    names = [
        "id",
        "email",
        "display_name",
        "role",
        "tenant",
        "is_active",
        "created_at",
        "updated_at",
    ]
    rows = db.query(f"SELECT {', '.join(names)} FROM {db.app}.users FINAL WHERE tenant = {{t:String}} ORDER BY email",
                    {"t": tenant}, account="rw").rows  # fmt: skip
    return [User(**dict(zip(names, r, strict=True))) for r in rows]


class UserService:
    CACHE_SECONDS = 5.0

    def __init__(
        self, db: Database, settings: Settings,
        custom_roles: Callable[[str], dict[str, frozenset[Permission]]] | None = None,
    ) -> None:  # fmt: skip
        self.db = db
        self.settings = settings
        self._custom_roles = custom_roles or (lambda _tenant: {})
        self.table = f"{db.app}.users"
        self._hasher = PasswordHasher()
        # Verified for unknown emails, so timing does not show which accounts exist.
        self._dummy_hash = self._hasher.hash("not-a-real-password")
        self._lock = threading.Lock()  # serialises the check-then-write on email and last admin
        self._sessions: dict[str, tuple[float, StoredUser]] = {}

    # --- storage ---

    def _select(self, where: str, params: dict[str, Any]) -> list[StoredUser]:
        result = self.db.query(
            f"SELECT {', '.join(_COLUMNS[:-1])} FROM {self.table} FINAL WHERE {where} "
            "ORDER BY email",
            params,
            account="rw",
        )
        return [StoredUser(**row) for row in result.dicts()]

    def _write(self, u: StoredUser) -> None:
        row = [u.id, u.email, u.display_name, u.password_hash, u.role, u.tenant, u.is_active,
               u.token_version, u.created_at, u.updated_at, time.time_ns()]  # fmt: skip
        self.db.insert(self.table, [row], _COLUMNS)
        self._sessions.clear()

    def by_email(self, email: str) -> StoredUser | None:
        found = self._select("email = {e:String}", {"e": email})
        return found[0] if found else None

    def by_id(self, user_id: UUID) -> StoredUser:
        found = self._select("id = {id:UUID}", {"id": str(user_id)})
        if not found:
            raise NotFoundError("This user does not exist.")
        return found[0]

    def all(self, tenant: str = DEFAULT) -> list[User]:
        return [u.public() for u in self._select("tenant = {t:String}", {"t": tenant})]

    # --- roles ---

    def permissions(self, user: User) -> frozenset[Permission]:
        found = ROLE_PERMISSIONS.get(user.role)
        if found is None:
            found = self._custom_roles(user.tenant).get(user.role, frozenset())
        if user.role == "admin" and user.tenant == DEFAULT:
            found = found | {"tenants:manage"}
        return found

    def check_role(
        self, role: str, tenant: str, granted_by: frozenset[Permission] | None = None
    ) -> None:
        known = ROLE_PERMISSIONS | self._custom_roles(tenant)
        if role not in known:
            raise BadRequestError(f"There is no role named {role}.")
        # Restricted referrals are closed to administrators, who still decide who may read them.
        if granted_by is not None and not known[role] - {"restricted:read"} <= granted_by:
            raise ForbiddenError("You cannot give a role that has more rights than your own.")

    # --- changes ---

    def _hash(self, password: SecretStr) -> str:
        plain = password.get_secret_value()
        if not MIN_PASSWORD <= len(plain) <= 200:
            raise BadRequestError(f"Use a password of {MIN_PASSWORD} to 200 characters.")
        return self._hasher.hash(plain)

    def create(
        self, data: UserCreate, tenant: str = DEFAULT,
        granted_by: frozenset[Permission] | None = None,
    ) -> User:  # fmt: skip
        self.check_role(data.role, tenant, granted_by)
        password_hash = self._hash(data.password)
        now = datetime.now(UTC)
        with self._lock:
            if self.by_email(data.email):
                raise ConflictError("A user with this email already exists.")
            user = StoredUser(
                id=uuid4(), email=data.email, display_name=data.display_name, role=data.role,
                tenant=tenant, is_active=True, created_at=now, updated_at=now,
                password_hash=password_hash, token_version=1,
            )  # fmt: skip
            self._write(user)
        return user.public()

    def update(
        self, user_id: UUID, data: UserUpdate, tenant: str = DEFAULT,
        granted_by: frozenset[Permission] | None = None,
    ) -> User:  # fmt: skip
        if data.role:
            self.check_role(data.role, tenant, granted_by)
        password_hash = self._hash(data.password) if data.password else None
        with self._lock:
            user = self.by_id(user_id)
            if user.tenant != tenant:
                raise NotFoundError("This user does not exist.")
            if (
                granted_by is not None
                and not self.permissions(user) - {"tenants:manage"} <= granted_by
            ):
                raise ForbiddenError("This user has more rights than you.")
            changes = data.model_dump(exclude_none=True, exclude={"password"})
            loses_admin = (
                user.role == "admin"
                and user.is_active
                and (changes.get("role", "admin") != "admin" or changes.get("is_active") is False)
            )
            if loses_admin and self._active_admins(tenant) <= 1:
                raise ConflictError("This is the last active administrator.")
            if password_hash:
                changes["password_hash"] = password_hash
            # New role, new password or a disabled account: old sessions stop working.
            if {"role", "is_active", "password_hash"} & changes.keys():
                changes["token_version"] = user.token_version + 1
            updated = user.model_copy(update={**changes, "updated_at": datetime.now(UTC)})
            self._write(updated)
        return updated.public()

    def create_external(self, email: str, name: str, role: str, tenant: str) -> StoredUser:
        """An account that only the identity provider can open: its password matches nothing."""
        self.check_role(role, tenant)
        now = datetime.now(UTC)
        with self._lock:
            if self.by_email(email):
                raise ConflictError("A user with this email already exists.")
            user = StoredUser(
                id=uuid4(), email=email, display_name=name[:80] or email, role=role, tenant=tenant,
                is_active=True, created_at=now, updated_at=now, token_version=1,
                password_hash="!",  # noqa: S106  # not a hash, so nothing matches
            )  # fmt: skip
            self._write(user)
        return user

    def _active_admins(self, tenant: str) -> int:
        where = "role = 'admin' AND is_active = true AND tenant = {t:String}"
        return len(self._select(where, {"t": tenant}))

    def forget_sessions(self) -> None:
        """Rights have changed, so look at the accounts again."""
        self._sessions.clear()

    def ensure_demo_users(self) -> int:
        added = 0
        for email, name, role in DEMO_USERS:
            if self.by_email(email) is None:
                self.create(
                    UserCreate(email=email, display_name=name, role=role,
                               password=self.settings.demo_password)
                )  # fmt: skip
                added += 1
        return added

    # --- sessions ---

    def check_password(self, email: str, password: str) -> StoredUser | None:
        user = self.by_email(email)
        try:
            self._hasher.verify(user.password_hash if user else self._dummy_hash, password)
        except (VerificationError, InvalidHashError):
            return None
        return user if user and user.is_active else None

    def issue_token(self, user: StoredUser, session: str = "") -> tuple[str, datetime]:
        now = datetime.now(UTC)
        expires = now + timedelta(minutes=self.settings.access_token_minutes)
        token = jwt.encode(
            {"iss": ISSUER, "sub": str(user.id), "ver": user.token_version, "jti": uuid4().hex,
             "iat": now, "exp": expires, **({"ses": session} if session else {})},
            self.settings.jwt_secret.get_secret_value(),
            algorithm=ALGORITHM,
        )  # fmt: skip
        return token, expires

    def _claims(self, token: str) -> dict[str, Any]:
        try:
            claims: dict[str, Any] = jwt.decode(
                token, self.settings.jwt_secret.get_secret_value(), algorithms=[ALGORITHM],
                issuer=ISSUER, options={"require": ["exp", "sub", "jti", "ver"]},
            )  # fmt: skip
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Your session has ended. Sign in again.") from exc
        return claims

    def authenticate(self, token: str) -> User:
        return self.authenticate_session(token)[0]

    def authenticate_session(self, token: str) -> tuple[User, str]:
        """The account, and the id of its session. Tokens of version 0.4 have no session."""
        claims = self._claims(token)
        return self._account(claims).public(), str(claims.get("ses", ""))

    def _account(self, claims: dict[str, Any]) -> StoredUser:
        jti = str(claims["jti"])
        cached = self._sessions.get(jti)
        if cached and time.monotonic() - cached[0] < self.CACHE_SECONDS:
            return cached[1]
        ended = AuthenticationError("Your session has ended. Sign in again.")
        try:
            user = self.by_id(UUID(str(claims["sub"])))
        except (NotFoundError, ValueError) as exc:
            raise ended from exc
        if not user.is_active or user.token_version != claims["ver"] or self._is_revoked(jti):
            raise ended
        if len(self._sessions) > 5000:
            self._sessions.clear()
        self._sessions[jti] = (time.monotonic(), user)
        return user

    def _is_revoked(self, jti: str) -> bool:
        result = self.db.query(
            f"SELECT count() FROM {self.db.app}.revoked_tokens WHERE jti = {{jti:String}}",
            {"jti": jti},
            account="rw",
        )
        return bool(result.rows[0][0])

    def revoke(self, token: str) -> None:
        claims = self._claims(token)
        expires = datetime.fromtimestamp(claims["exp"], UTC)
        self.db.insert(
            f"{self.db.app}.revoked_tokens", [[claims["jti"], expires]], ["jti", "expires_at"]
        )
        self._sessions.pop(str(claims["jti"]), None)


def disable_tenant_users(db: Database, tenant: str) -> None:
    """For the command that removes a tenant."""
    rows = db.query(
        f"SELECT {', '.join(_COLUMNS[:-1])} FROM {db.app}.users FINAL WHERE tenant = {{t:String}}",
        {"t": tenant},
        account="rw",
    ).dicts()
    changed = [
        [*{**row, "is_active": False, "token_version": row["token_version"] + 1}.values(),
         time.time_ns()]
        for row in rows
    ]  # fmt: skip
    if changed:
        db.insert(f"{db.app}.users", changed, _COLUMNS)
