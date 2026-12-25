import logging
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.api.deps import (
    COOKIE,
    CurrentUser,
    Services,
    ServicesDep,
    client_ip,
    read_token,
)
from app.core.errors import AuthenticationError, RateLimitedError
from app.core.tenants import DEFAULT
from app.services.users import Permission, StoredUser, User

logger = logging.getLogger("auth")
router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Annotated[str, Field(max_length=254)]
    password: SecretStr = Field(max_length=200)


class TenantName(BaseModel):
    slug: str
    name: str


class Session(BaseModel):
    user: User
    permissions: list[Permission]
    tenant: TenantName
    tenants: list[TenantName] = []  # those an administrator of the platform can open


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_at: datetime


def _session(services: Services, user: User) -> Session:
    permissions = services.users.permissions(user)
    known = services.platform.tenants.by_slug()
    own = known.get(user.tenant)
    everyone = [TenantName(slug=t.slug, name=t.name) for t in known.values()]
    return Session(
        user=user, permissions=sorted(permissions),
        tenant=TenantName(slug=user.tenant, name=own.name if own else user.tenant),
        tenants=everyone if "tenants:manage" in permissions else [],
    )  # fmt: skip


def _login(data: LoginRequest, request: Request, services: Services) -> StoredUser:
    email, ip = data.email.strip().lower(), client_ip(request)
    settings, audit = services.settings, services.audit
    failures = audit.count_recent(
        "auth.login", settings.login_window_seconds, actor_email=email, outcome="failure", ip=ip
    )
    if failures >= settings.login_max_failures:
        audit.record("auth.login", outcome="denied", actor_email=email, ip=ip,
                     details={"reason": "rate_limited"})  # fmt: skip
        raise RateLimitedError("Too many failed sign-ins. Wait a few minutes and try again.")
    user = services.users.check_password(email, data.password.get_secret_value())
    if user is None:
        audit.record("auth.login", outcome="failure", actor_email=email, ip=ip)
        logger.info("login_failed", extra={"ip": ip})
        raise AuthenticationError("The email or password is wrong.")
    audit.record("auth.login", actor_id=str(user.id), actor_email=user.email,
                 actor_role=user.role, ip=ip, details={"tenant": user.tenant})  # fmt: skip
    if user.tenant != DEFAULT:
        # Sign-ins are limited in one place, and each tenant also sees its own.
        services.platform.services(user.tenant).audit.record(
            "auth.login", actor_id=str(user.id), actor_email=user.email, actor_role=user.role,
            ip=ip,
        )  # fmt: skip
    return user


@router.post("/login")
def login(
    data: LoginRequest, request: Request, response: Response, services: ServicesDep
) -> Session:
    """Sign in from the web app. Sets an HttpOnly session cookie."""
    user = _login(data, request, services)
    token, _expires = services.users.issue_token(user)
    response.set_cookie(
        COOKIE, token, max_age=services.settings.access_token_minutes * 60, httponly=True,
        secure=services.settings.cookie_secure, samesite="strict", path="/api",
    )  # fmt: skip
    return _session(services, user.public())


@router.post("/token")
def token(data: LoginRequest, request: Request, services: ServicesDep) -> Token:
    """Sign in from a script. Send the token as `Authorization: Bearer <token>`."""
    value, expires = services.users.issue_token(_login(data, request, services))
    return Token(access_token=value, expires_at=expires)


@router.get("/me")
def me(services: ServicesDep, user: CurrentUser) -> Session:
    return _session(services, user)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, services: ServicesDep, user: CurrentUser) -> None:
    services.users.revoke(read_token(request))
    services.audit.record("auth.logout", actor_id=str(user.id), actor_email=user.email,
                          actor_role=user.role, ip=client_ip(request))  # fmt: skip
    response.delete_cookie(COOKIE, path="/api")
