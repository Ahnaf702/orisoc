"""Single sign-on with OpenID Connect: authorization code flow with PKCE.

A person is known by the issuer and the subject, never by the email alone. An account that exists
already is linked only by somebody who is signed in to it.
"""

import base64
import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode
from uuid import UUID

import httpx
import jwt
from pydantic import SecretStr, TypeAdapter, ValidationError

from app.core.errors import AuthenticationError, BadRequestError, ConflictError, UpstreamError
from app.core.postgres import Pool, Postgres
from app.services.credentials import CredentialService
from app.services.sign_in import SignInService, SsoSettings
from app.services.users import Email, StoredUser, UserService, UserUpdate

ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"]
METADATA_SECONDS = 3600
KEYS_SECONDS = 60  # an unknown key makes us look again, but not more often
STATE_MINUTES = 10
LEEWAY = 60


@dataclass
class _Provider:
    read_at: float
    metadata: dict[str, Any]
    keys: dict[str, Any]
    keys_at: float = 0


@dataclass(frozen=True)
class SsoResult:
    user: StoredUser
    factors: list[str]
    is_link: bool = False
    is_new: bool = False


def hash_state(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class SsoService:
    def __init__(
        self, pool: Pool, users: UserService, sign_in: SignInService, key: SecretStr,
        public_url: str, *, transport: httpx.BaseTransport | None = None, strict: bool = True,
    ) -> None:  # fmt: skip
        self.pool = pool
        self.users = users
        self.sign_in = sign_in
        self._key = key
        self.redirect_uri = f"{public_url.rstrip('/')}/api/v1/auth/sso/callback"
        self.strict = strict  # refuse providers without TLS
        self._client = httpx.Client(timeout=10, transport=transport, follow_redirects=False)
        self._providers: dict[str, _Provider] = {}
        self._lock = threading.Lock()

    # --- the provider ---

    def _get(self, url: str) -> dict[str, Any]:
        self._check_url(url)
        try:
            response = self._client.get(url)
            response.raise_for_status()
            found = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise UpstreamError("The identity provider does not answer.") from exc
        if not isinstance(found, dict):
            raise UpstreamError("The identity provider sent something unexpected.")
        return found

    def _check_url(self, url: str) -> None:
        if self.strict and not url.startswith("https://"):
            raise BadRequestError("The identity provider has to use https.")

    def _provider(self, issuer: str) -> _Provider:
        with self._lock:
            known = self._providers.get(issuer)
            if known and time.monotonic() - known.read_at < METADATA_SECONDS:
                return known
        metadata = self._get(f"{issuer.rstrip('/')}/.well-known/openid-configuration")
        if metadata.get("issuer") != issuer:
            raise UpstreamError("The identity provider names another issuer than the settings.")
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            self._check_url(str(metadata.get(name, "")))
        found = _Provider(time.monotonic(), metadata, {})
        with self._lock:
            self._providers[issuer] = found
        return found

    def _key_for(self, provider: _Provider, token: str) -> Any:
        try:
            kid = str(jwt.get_unverified_header(token).get("kid", ""))
        except jwt.PyJWTError as exc:
            raise AuthenticationError("The answer of the identity provider is not valid.") from exc
        if kid not in provider.keys and time.monotonic() - provider.keys_at > KEYS_SECONDS:
            content = self._get(provider.metadata["jwks_uri"])
            keys = {}
            for item in content.get("keys", []):
                if item.get("use", "sig") == "sig" and item.get("kty") in ("RSA", "EC", "OKP"):
                    try:
                        keys[str(item.get("kid", ""))] = jwt.PyJWK(item)
                    except jwt.PyJWTError:
                        continue
            provider.keys, provider.keys_at = keys, time.monotonic()
        if kid not in provider.keys:
            raise AuthenticationError("The identity provider used an unknown key.")
        return provider.keys[kid]

    # --- the flow ---

    def _settings(self, tenant: str) -> SsoSettings:
        found = self.sign_in.policy(tenant).sso
        if not found.is_enabled:
            raise BadRequestError("Single sign-on is not turned on.")
        return found

    def start(self, tenant: str, user_id: UUID | None = None, *, again: bool = False
              ) -> tuple[str, str]:  # fmt: skip
        """The address of the provider, and the state that the browser has to bring back."""
        settings = self._settings(tenant)
        provider = self._provider(settings.issuer)
        state = f"{tenant}.{secrets.token_urlsafe(32)}"
        nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        Postgres(self.pool, tenant).run(
            "INSERT INTO login_states (state, nonce, verifier, user_id) VALUES (%s, %s, %s, %s)",
            [hash_state(state), nonce, verifier, user_id],
        )
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        query = {
            "response_type": "code", "client_id": settings.client_id, "scope": settings.scopes,
            "redirect_uri": self.redirect_uri, "state": state, "nonce": nonce,
            "code_challenge": challenge.rstrip(b"=").decode(), "code_challenge_method": "S256",
            **({"prompt": "login", "max_age": "0"} if again else {}),
        }  # fmt: skip
        address = str(provider.metadata["authorization_endpoint"])
        return f"{address}{'&' if '?' in address else '?'}{urlencode(query)}", state

    def finish(self, state: str, code: str) -> SsoResult:
        tenant = state.partition(".")[0]
        pg = Postgres(self.pool, tenant)
        # Deleted at once, so that an answer works only one time.
        row = pg.one(
            "DELETE FROM login_states WHERE state = %s "
            f"AND created_at > now() - interval '{STATE_MINUTES} minutes' "
            "RETURNING nonce, verifier, user_id", [hash_state(state)],
        )  # fmt: skip
        if row is None:
            raise AuthenticationError("This sign-in took too long. Start again.")
        settings = self._settings(tenant)
        claims = self._claims(settings, self._exchange(pg, settings, code, row["verifier"]),
                              row["nonce"])  # fmt: skip
        factors = ["provider"]
        proofs = {*_words(claims.get("amr")), *_words(claims.get("acr"))}
        if proofs & set(settings.second_factor_values):
            factors.append("second")
        if row["user_id"]:
            user = self._link(pg, settings, claims, row["user_id"])
            return SsoResult(user, factors, is_link=True)
        return self._account(pg, tenant, settings, claims, factors)

    def _exchange(self, pg: Postgres, settings: SsoSettings, code: str, verifier: str) -> str:
        provider = self._provider(settings.issuer)
        data = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                "redirect_uri": self.redirect_uri, "client_id": settings.client_id}  # fmt: skip
        auth = None
        if settings.credential:
            secret = CredentialService(pg, self._key).value(settings.credential)
            if secret is None:
                raise BadRequestError("The credential of the single sign-on is missing.")
            methods = provider.metadata.get("token_endpoint_auth_methods_supported")
            if methods and "client_secret_basic" not in methods:
                data["client_secret"] = secret
            else:
                auth = httpx.BasicAuth(settings.client_id, secret)
        try:
            response = self._client.post(
                provider.metadata["token_endpoint"], data=data,
                auth=auth or httpx.USE_CLIENT_DEFAULT,
            )  # fmt: skip
            answer = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise UpstreamError("The identity provider does not answer.") from exc
        if response.status_code != 200 or not isinstance(answer.get("id_token"), str):
            raise AuthenticationError("The identity provider refused this sign-in.")
        return str(answer["id_token"])

    def _claims(self, settings: SsoSettings, token: str, nonce: str) -> dict[str, Any]:
        provider = self._provider(settings.issuer)
        key = self._key_for(provider, token)
        try:
            claims: dict[str, Any] = jwt.decode(
                token, key.key, algorithms=ALGORITHMS, audience=settings.client_id,
                issuer=settings.issuer, leeway=LEEWAY,
                options={"require": ["exp", "iat", "sub", "aud", "iss", "nonce"]},
            )  # fmt: skip
        except (jwt.PyJWTError, TypeError, ValueError) as exc:
            raise AuthenticationError("The answer of the identity provider is not valid.") from exc
        audience = claims["aud"]
        several = isinstance(audience, list) and len(audience) > 1
        if (several or "azp" in claims) and claims.get("azp") != settings.client_id:
            raise AuthenticationError("This sign-in was meant for another application.")
        if not secrets.compare_digest(str(claims["nonce"]), nonce):
            raise AuthenticationError("This answer belongs to another sign-in.")
        if not str(claims["sub"]):
            raise AuthenticationError("The identity provider did not say who this is.")
        return claims

    # --- accounts ---

    def role_for(self, settings: SsoSettings, claims: dict[str, Any]) -> str:
        groups = set(_words(claims.get(settings.groups_claim), split=False))
        for item in settings.roles:
            if item.group in groups:
                return item.role
        raise AuthenticationError("Your groups do not give access to OriSOC. Ask an administrator.")

    def accept(self, tenant: str, settings: SsoSettings, claims: dict[str, Any], factors: list[str]
               ) -> SsoResult:  # fmt: skip
        """The account of a person whom a directory or a SAML provider vouched for. The same rules
        as for OpenID Connect: the groups decide about the role, and an email alone is no proof."""
        return self._account(Postgres(self.pool, tenant), tenant, settings, claims, factors)

    def connect(
        self, tenant: str, settings: SsoSettings, claims: dict[str, Any], user_id: UUID
    ) -> StoredUser:
        """Joins an account that somebody is signed in to with the identity that was just proven."""
        return self._link(Postgres(self.pool, tenant), settings, claims, user_id)

    def _account(self, pg: Postgres, tenant: str, settings: SsoSettings, claims: dict[str, Any],
                 factors: list[str]) -> SsoResult:  # fmt: skip
        issuer, subject = settings.issuer, str(claims["sub"])
        role = self.role_for(settings, claims)
        row = pg.one(
            "UPDATE user_identities SET last_login = now() WHERE issuer = %s AND subject = %s "
            "RETURNING user_id", [issuer, subject],
        )  # fmt: skip
        if row:
            user = self.users.by_id(row["user_id"])
            if user.tenant != tenant or not user.is_active:
                raise AuthenticationError("This account is turned off.")
            if user.role != role:
                # The directory decides. Older sessions of this person end with the change.
                self.users.update(user.id, UserUpdate(role=role), tenant)
                user = self.users.by_id(user.id)
            return SsoResult(user, factors)
        email = self._email(claims)
        if self.users.by_email(email):
            raise ConflictError(
                "There is an account with this email already. Sign in to it with your password, "
                "and connect it under Account. The email alone is no proof."
            )
        if not settings.create_users:
            raise AuthenticationError("You have no account yet. Ask an administrator.")
        user = self.users.create_external(email, str(claims.get("name") or email), role, tenant)
        self._remember(pg, issuer, subject, user.id, email)
        return SsoResult(user, factors, is_new=True)

    def _link(self, pg: Postgres, settings: SsoSettings, claims: dict[str, Any], user_id: UUID
              ) -> StoredUser:  # fmt: skip
        user = self.users.by_id(user_id)
        self.role_for(settings, claims)
        self._remember(pg, settings.issuer, str(claims["sub"]), user.id, self._email(claims))
        return user

    @staticmethod
    def _remember(pg: Postgres, issuer: str, subject: str, user_id: UUID, email: str) -> None:
        row = pg.one(
            "INSERT INTO user_identities (issuer, subject, user_id, email, last_login) "
            "VALUES (%s, %s, %s, %s, now()) ON CONFLICT (tenant, issuer, subject) "
            "DO UPDATE SET last_login = now() RETURNING user_id",
            [issuer, subject, user_id, email],
        )
        if row and row["user_id"] != user_id:
            raise ConflictError("This identity belongs to another account already.")

    @staticmethod
    def _email(claims: dict[str, Any]) -> str:
        if claims.get("email_verified") is False:
            raise AuthenticationError("The identity provider has not verified your email yet.")
        try:
            return TypeAdapter(Email).validate_python(claims.get("email"))
        except ValidationError as exc:
            raise AuthenticationError("The identity provider did not send an email.") from exc

    def identities(self, tenant: str, user_id: UUID) -> list[dict[str, Any]]:
        return [dict(r) for r in Postgres(self.pool, tenant).all(
            "SELECT issuer, email, created_at, last_login FROM user_identities "
            "WHERE user_id = %s ORDER BY created_at", [user_id],
        )]  # fmt: skip

    def unlink(self, tenant: str, user_id: UUID) -> int:
        return Postgres(self.pool, tenant).run(
            "DELETE FROM user_identities WHERE user_id = %s", [user_id]
        )


def _words(value: Any, *, split: bool = True) -> list[str]:
    if isinstance(value, str):
        return value.split() if split else [value]
    return [str(v) for v in value] if isinstance(value, list) else []
