import logging
import secrets
from datetime import datetime
from typing import Annotated, Any
from urllib.parse import quote

import segno
from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.api.deps import (
    COOKIE,
    Services,
    ServicesDep,
    SignedInDep,
    client_ip,
    read_token,
)
from app.core.errors import (
    AppError,
    AuthenticationError,
    BadRequestError,
    ForbiddenError,
    RateLimitedError,
    SecondFactorError,
)
from app.core.tenants import DEFAULT, SLUG
from app.services.factors import Enrollment, FactorState
from app.services.sign_in import SessionInfo, SignedIn
from app.services.users import Permission, StoredUser, User

logger = logging.getLogger("auth")
router = APIRouter(prefix="/auth", tags=["auth"])
STATE_COOKIE = "orisoc_sso"
TenantSlug = Annotated[str, Query(pattern=SLUG)]


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: Annotated[str, Field(max_length=254)]
    password: SecretStr = Field(max_length=200)
    code: str = Field(default="", max_length=40)  # of the second factor, or a recovery code


class TenantName(BaseModel):
    slug: str
    name: str


class Session(BaseModel):
    user: User
    permissions: list[Permission]
    tenant: TenantName
    tenants: list[TenantName] = []  # those an administrator of the platform can open
    must_enroll: bool = False  # a second factor has to be set up before anything else


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_at: datetime


def _session(services: Services, who: SignedIn) -> Session:
    user, permissions = who.user, who.permissions
    known = services.platform.tenants.by_slug()
    own = known.get(user.tenant)
    everyone = [TenantName(slug=t.slug, name=t.name) for t in known.values()]
    return Session(
        user=user, permissions=sorted(permissions),
        tenant=TenantName(slug=user.tenant, name=own.name if own else user.tenant),
        tenants=everyone if "tenants:manage" in permissions else [], must_enroll=who.must_enroll,
    )  # fmt: skip


def _record(
    services: Services, user: StoredUser, ip: str, action: str = "auth.login", **details: Any
) -> None:
    """Sign-ins are limited in one place, and each tenant also sees its own."""
    for tenant in dict.fromkeys((DEFAULT, user.tenant)):
        audit = services.audit if tenant == DEFAULT else services.platform.services(tenant).audit
        audit.record(
            action, actor_id=str(user.id), actor_email=user.email, actor_role=user.role, ip=ip,
            details={"tenant": user.tenant, **details},
        )  # fmt: skip


def _login(data: LoginRequest, request: Request, services: Services) -> tuple[str, datetime]:
    email, ip = data.email.strip().lower(), client_ip(request)
    settings, audit, platform = services.settings, services.audit, services.platform
    failures = audit.count_recent(
        "auth.login", settings.login_window_seconds, actor_email=email, outcome="failure", ip=ip
    )
    if failures >= settings.login_max_failures:
        audit.record("auth.login", outcome="denied", actor_email=email, ip=ip,
                     details={"reason": "rate_limited"})  # fmt: skip
        raise RateLimitedError("Too many failed sign-ins. Wait a few minutes and try again.")

    def refuse(reason: str, message: str) -> AuthenticationError:
        audit.record("auth.login", outcome="failure", actor_email=email, ip=ip,
                     details={"reason": reason})  # fmt: skip
        logger.info("login_failed", extra={"ip": ip, "reason": reason})
        return AuthenticationError(message)

    user = services.users.check_password(email, data.password.get_secret_value())
    if user is None or not platform.sign_in.allows_password(user):
        raise refuse("password", "The email or password is wrong.")
    factors = ["password"]
    if platform.factors.state(user.tenant, user.id).is_on:
        if not data.code.strip():
            raise SecondFactorError("Enter the code of your authenticator app.")
        proof = platform.factors.check(user.tenant, user.id, data.code)
        if not proof:
            raise refuse("code", "This code is wrong or was used already.")
        factors.append("second")
        if proof == "recovery":
            _record(services, user, ip, "auth.recovery_code")
    if platform.sign_in.is_emergency(user):
        _record(services, user, ip, "auth.emergency")
        logger.warning("emergency_sign_in", extra={"user_id": str(user.id)})
    _record(services, user, ip, factors=factors)
    return platform.sign_in.start(user, method="password", factors=factors, ip=ip,
                                  agent=request.headers.get("user-agent", ""))  # fmt: skip


def _set_cookie(response: Response, services: Services, token: str) -> None:
    response.set_cookie(
        COOKIE, token, max_age=services.settings.access_token_minutes * 60, httponly=True,
        secure=services.settings.cookie_secure, samesite="strict", path="/api",
    )  # fmt: skip


@router.post("/login")
def login(
    data: LoginRequest, request: Request, response: Response, services: ServicesDep
) -> Session:
    """Sign in from the web app. Sets an HttpOnly session cookie."""
    token, _expires = _login(data, request, services)
    _set_cookie(response, services, token)
    return _session(services, services.platform.sign_in.check(token))


@router.post("/token")
def token(data: LoginRequest, request: Request, services: ServicesDep) -> Token:
    """Sign in from a script. Send the token as `Authorization: Bearer <token>`. For systems, an
    API token is better: it has its own rights and can be revoked alone."""
    value, expires = _login(data, request, services)
    return Token(access_token=value, expires_at=expires)


@router.get("/me")
def me(services: ServicesDep, who: SignedInDep) -> Session:
    return _session(services, who)


# --- single sign-on ---


class SignInOptions(BaseModel):
    passwords: bool
    sso: str = ""  # the text of the button


@router.get("/options")
def options(services: ServicesDep, tenant: TenantSlug = DEFAULT) -> SignInOptions:
    """What the sign-in page offers. It answers the same for tenants that do not exist."""
    known = services.platform.tenants.by_slug().get(tenant)
    if known is None or known.status != "active":
        return SignInOptions(passwords=True)
    policy = services.platform.sign_in.policy(tenant)
    return SignInOptions(passwords=True, sso=policy.sso.name if policy.sso.is_enabled else "")


def _to_provider(services: Services, address: str, state: str) -> RedirectResponse:
    response = RedirectResponse(address, status_code=303)
    # Binds the answer to this browser. Lax, because the provider sends the browser back.
    response.set_cookie(
        STATE_COOKIE, state, max_age=600, httponly=True, samesite="lax",
        secure=services.settings.cookie_secure, path="/api/v1/auth/sso",
    )  # fmt: skip
    return response


@router.get("/sso/start", include_in_schema=False)
def sso_start(services: ServicesDep, tenant: TenantSlug = DEFAULT, again: bool = False
              ) -> RedirectResponse:  # fmt: skip
    services.platform.services(tenant)  # refuses tenants that are not active
    return _to_provider(services, *services.platform.sso.start(tenant, again=again))


@router.get("/sso/link", include_in_schema=False)
def sso_link(services: ServicesDep, who: SignedInDep) -> RedirectResponse:
    """Connects the account that is signed in with an identity at the provider."""
    if who.method == "token" or who.must_enroll:
        raise ForbiddenError("Sign in with your account first.")
    return _to_provider(services, *services.platform.sso.start(who.user.tenant, who.user.id))


@router.get("/sso/callback", include_in_schema=False)
def sso_callback(
    request: Request, services: ServicesDep, state: Annotated[str, Query(max_length=200)] = "",
    code: Annotated[str, Query(max_length=4000)] = "",
) -> RedirectResponse:  # fmt: skip
    platform, ip = services.platform, client_ip(request)
    try:
        expected = request.cookies.get(STATE_COOKIE, "")
        if not state or not expected or not secrets.compare_digest(state, expected):
            raise AuthenticationError("This sign-in was started in another browser. Start again.")
        if not code:
            raise AuthenticationError("The identity provider refused this sign-in.")
        result = platform.sso.finish(state, code)
    except AppError as exc:
        services.audit.record("auth.sso", outcome="failure", ip=ip, details={"reason": exc.message})
        logger.info("sso_failed", extra={"ip": ip, "reason": exc.message})
        response = RedirectResponse(f"/?sign_in_error={quote(exc.message)}", status_code=303)
        response.delete_cookie(STATE_COOKIE, path="/api/v1/auth/sso")
        return response
    user = result.user
    if result.is_link:
        _record(services, user, ip, "auth.identity_linked")
        response = RedirectResponse("/account", status_code=303)
    else:
        _record(services, user, ip, factors=result.factors, method="sso", is_new=result.is_new)
        token, _ = platform.sign_in.start(
            user, method="sso", factors=result.factors, ip=ip,
            agent=request.headers.get("user-agent", ""),
        )  # fmt: skip
        response = RedirectResponse("/", status_code=303)
        _set_cookie(response, services, token)
    response.delete_cookie(STATE_COOKIE, path="/api/v1/auth/sso")
    return response


# --- the own account ---


class Account(BaseModel):
    second_factor: FactorState
    can_enroll: bool
    identities: list[dict[str, Any]]
    sessions: list[SessionInfo]
    sso: str = ""
    method: str


class EnrollmentAnswer(Enrollment):
    qr: str  # an SVG image


class CodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: Annotated[str, Field(min_length=6, max_length=40)]


class ProofInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: SecretStr = Field(default=SecretStr(""), max_length=200)
    code: str = Field(default="", max_length=40)


def _person(who: SignedInDep) -> SignedIn:
    if who.method == "token" or not who.session:
        raise ForbiddenError("Sign in again with your account to do this.")
    return who


Person = Annotated[SignedIn, Depends(_person)]


@router.get("/account")
def account(services: ServicesDep, who: Person) -> Account:
    platform, user = services.platform, who.user
    policy = platform.sign_in.policy(user.tenant)
    return Account(
        second_factor=platform.factors.state(user.tenant, user.id),
        can_enroll=services.credentials.is_ready, method=who.method,
        identities=platform.sso.identities(user.tenant, user.id),
        sessions=platform.sign_in.sessions(user.tenant, user.id, who.session),
        sso=policy.sso.name if policy.sso.is_enabled else "",
    )  # fmt: skip


@router.post("/second-factor")
def begin_second_factor(services: ServicesDep, who: Person) -> EnrollmentAnswer:
    found = services.platform.factors.begin(who.user.tenant, who.user.id, who.user.email)
    image = segno.make(found.uri, error="m").svg_inline(scale=5, border=2)
    return EnrollmentAnswer(**found.model_dump(), qr=image)


@router.post("/second-factor/confirm")
def confirm_second_factor(
    data: CodeInput, request: Request, services: ServicesDep, who: Person
) -> dict[str, list[str]]:
    platform, user = services.platform, who.user
    codes = platform.factors.confirm(user.tenant, user.id, data.code)
    platform.sign_in.proven(who, second=True)
    platform.sign_in.end(user.tenant, user.id, keep=who.session)
    platform.services(user.tenant).audit.record(
        "auth.second_factor_on", actor_id=str(user.id), actor_email=user.email,
        actor_role=user.role, ip=client_ip(request),
    )  # fmt: skip
    return {"recovery_codes": codes}


@router.post("/second-factor/remove", status_code=204)
def remove_second_factor(
    data: ProofInput, request: Request, services: ServicesDep, who: Person
) -> None:
    platform, user = services.platform, who.user
    _prove(data, request, services, who)
    if platform.sign_in.needs_factor(user, who.permissions):
        raise ForbiddenError("Your role needs a second factor, so it cannot be removed.")
    platform.factors.remove(user.tenant, user.id)
    platform.services(user.tenant).audit.record(
        "auth.second_factor_off", actor_id=str(user.id), actor_email=user.email,
        actor_role=user.role, ip=client_ip(request),
    )  # fmt: skip


def _prove(data: ProofInput, request: Request, services: Services, who: SignedIn) -> None:
    """The password, and the code when there is a second factor. The same limit as for sign-ins."""
    if who.method != "password":
        raise BadRequestError("Sign in again at your identity provider to confirm that it is you.")
    credentials = LoginRequest(email=who.user.email, password=data.password, code=data.code)
    token, _ = _login(credentials, request, services)
    # The check made a session. Only the proof is needed here.
    fresh = services.platform.sign_in.check(token)
    services.platform.sign_in.end(who.user.tenant, who.user.id, fresh.session)
    services.platform.sign_in.proven(who, second="second" in fresh.factors)


@router.post("/prove", status_code=204)
def prove(data: ProofInput, request: Request, services: ServicesDep, who: Person) -> None:
    """Confirms again who this is, for changes that need a fresh proof."""
    _prove(data, request, services, who)


@router.delete("/sessions/{session}", status_code=204)
def end_session(session: str, services: ServicesDep, who: Person) -> None:
    services.platform.sign_in.end(who.user.tenant, who.user.id, session[:64])


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, services: ServicesDep, who: SignedInDep) -> None:
    user = who.user
    if who.method == "token":
        raise ForbiddenError("An API token is ended by revoking it.")
    services.users.revoke(read_token(request))
    if who.session:
        services.platform.sign_in.end(user.tenant, user.id, who.session)
    services.audit.record("auth.logout", actor_id=str(user.id), actor_email=user.email,
                          actor_role=user.role, ip=client_ip(request))  # fmt: skip
    response.delete_cookie(COOKIE, path="/api")
