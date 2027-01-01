"""Single sign-on, the second factor, sessions, tokens for systems, and the policy above them."""

import json
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.services.factors import STEP, code_at
from tests.integration.conftest import PASSWORD

ISSUER = "https://id.example.com"
API = "/api/v1"
WEB = {"X-Requested-With": "orisoc"}


class Provider:
    """Answers like an OpenID Connect provider. What it claims can be changed for each test."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims: dict[str, Any] = {}
        self.kid = "one"
        self.sign_with: Any = None
        self.asked: list[dict[str, list[str]]] = []
        self.nonce = ""

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/keys",
                },
            )
        if path == "/keys":
            public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
            return httpx.Response(200, json={"keys": [{**public, "kid": self.kid, "use": "sig"}]})
        self.asked.append(parse_qs(request.content.decode()))
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": "orisoc",
            "iat": now,
            "exp": now + 300,
            "nonce": self.nonce,
            **self.claims,
        }
        token = jwt.encode(
            claims, self.sign_with or self.key, algorithm="RS256", headers={"kid": self.kid}
        )
        return httpx.Response(200, json={"id_token": token, "access_token": "x"})


@pytest.fixture(scope="module")
def provider(services: Services) -> Provider:
    found = Provider()
    services.platform.sso._client = httpx.Client(transport=httpx.MockTransport(found.handle))
    return found


SSO = {
    "is_enabled": True,
    "name": "Example ID",
    "issuer": ISSUER,
    "client_id": "orisoc",
    "create_users": True,
    "roles": [{"group": "soc-admins", "role": "admin"}, {"group": "soc", "role": "analyst"}],
}


@pytest.fixture
def policy(client: TestClient, as_admin: dict[str, str], services: Services) -> Iterator[Any]:
    def save(**values: Any) -> httpx.Response:
        return client.put(f"{API}/auth-policy", json=values, headers=as_admin)

    yield save
    services.pg.run("DELETE FROM auth_policy")
    services.platform.sign_in.forget()


@pytest.fixture
def browser(client: TestClient) -> TestClient:
    """Another browser: its own cookies, the same application."""
    return TestClient(client.app, follow_redirects=False)


def sso(browser: TestClient, provider: Provider, **claims: Any) -> httpx.Response:
    started = browser.get(f"{API}/auth/sso/start")
    assert started.status_code == 303, started.text
    asked = parse_qs(urlsplit(started.headers["location"]).query)
    assert asked["code_challenge_method"] == ["S256"]
    provider.nonce, provider.claims = asked["nonce"][0], claims
    return browser.get(f"{API}/auth/sso/callback", params={"state": asked["state"][0], "code": "c"})


def failed(response: httpx.Response) -> str:
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/?sign_in_error="), location
    return parse_qs(urlsplit(location).query)["sign_in_error"][0]


# --- single sign-on ---


def test_groups_give_a_role_and_the_directory_decides_again_each_time(
    browser: TestClient, provider: Provider, policy: Any, services: Services
) -> None:
    assert policy(sso=SSO).status_code == 200
    options = browser.get(f"{API}/auth/options").json()
    assert (options["passwords"], options["sso"]) == (True, "Example ID")
    person = {"sub": "s-1", "email": "Nadia@example.com", "name": "Nadia", "email_verified": True}
    done = sso(browser, provider, **person, groups=["other", "soc"])
    assert done.headers["location"] == "/"
    me = browser.get(f"{API}/auth/me").json()
    assert (me["user"]["email"], me["user"]["role"]) == ("nadia@example.com", "analyst")
    assert "code_verifier" in provider.asked[-1]

    # A new group changes the role, and a renamed mailbox is still the same person.
    sso(browser, provider, **{**person, "email": "new@example.com"}, groups=["soc-admins"])
    me = browser.get(f"{API}/auth/me").json()
    assert (me["user"]["email"], me["user"]["role"]) == ("nadia@example.com", "admin")
    # Without a group there is no way in, although the account exists.
    assert "groups" in failed(sso(browser, provider, **person, groups=[]))
    # Such an account has no password.
    refused = browser.post(
        f"{API}/auth/login", json={"email": "nadia@example.com", "password": "!"}, headers=WEB
    )
    assert refused.status_code == 401
    user = services.users.by_email("nadia@example.com")
    assert user
    from app.services.users import UserUpdate

    services.users.update(user.id, UserUpdate(is_active=False))
    assert "turned off" in failed(sso(browser, provider, **person, groups=["soc"]))


def test_the_email_alone_never_opens_an_existing_account(
    client: TestClient, browser: TestClient, provider: Provider, policy: Any
) -> None:
    policy(sso=SSO)
    person = {"sub": "s-2", "email": "analyst@example.com", "groups": ["soc"]}
    assert "already" in failed(sso(browser, provider, **person))
    # The owner connects it while being signed in.
    browser.post(
        f"{API}/auth/login",
        json={"email": "analyst@example.com", "password": PASSWORD},
        headers=WEB,
    )
    started = browser.get(f"{API}/auth/sso/link")
    asked = parse_qs(urlsplit(started.headers["location"]).query)
    provider.nonce, provider.claims = asked["nonce"][0], person
    done = browser.get(f"{API}/auth/sso/callback", params={"state": asked["state"][0], "code": "c"})
    assert done.headers["location"] == "/account"
    other = TestClient(client.app, follow_redirects=False)
    assert sso(other, provider, **person).headers["location"] == "/"
    assert other.get(f"{API}/auth/me").json()["user"]["email"] == "analyst@example.com"


@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({"aud": "another-app"}, "not valid"),
        ({"iss": "https://evil.example"}, "not valid"),
        ({"exp": 1}, "not valid"),
        ({"nonce": "old"}, "another sign-in"),
        ({"aud": ["orisoc", "b"], "azp": "b"}, "another application"),
        ({"email_verified": False}, "verified"),
        ({"sub": ""}, "who this is"),
    ],
)
def test_a_wrong_answer_is_refused(
    browser: TestClient, provider: Provider, policy: Any, change: dict[str, Any], text: str
) -> None:
    policy(sso=SSO)
    assert text in failed(
        sso(
            browser,
            provider,
            **{"sub": "s-3", "email": "x@example.com", "groups": ["soc"], **change},
        )
    )


def test_a_foreign_signature_a_second_use_and_another_browser_are_refused(
    client: TestClient, browser: TestClient, provider: Provider, policy: Any
) -> None:
    policy(sso=SSO)
    person = {"sub": "s-4", "email": "four@example.com", "groups": ["soc"]}
    provider.sign_with = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    try:
        assert "not valid" in failed(sso(browser, provider, **person))
    finally:
        provider.sign_with = None
    started = browser.get(f"{API}/auth/sso/start")
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    victim = TestClient(client.app, follow_redirects=False)
    assert "another browser" in failed(
        victim.get(f"{API}/auth/sso/callback", params={"state": state, "code": "c"})
    )
    provider.nonce = parse_qs(urlsplit(started.headers["location"]).query)["nonce"][0]
    provider.claims = person
    first = browser.get(f"{API}/auth/sso/callback", params={"state": state, "code": "c"})
    assert first.headers["location"] == "/"
    browser.cookies.set("orisoc_sso", state, path="/api/v1/auth/sso")
    assert "too long" in failed(
        browser.get(f"{API}/auth/sso/callback", params={"state": state, "code": "c"})
    )


# --- second factor ---


def enroll(browser: TestClient) -> tuple[bytes, list[str]]:
    import base64

    begun = browser.post(f"{API}/auth/second-factor", headers=WEB)
    assert begun.status_code == 200, begun.text
    assert begun.json()["qr"].startswith("<svg")
    secret = base64.b32decode(begun.json()["secret"])
    code = code_at(secret, int(time.time()) // STEP)
    done = browser.post(f"{API}/auth/second-factor/confirm", json={"code": code}, headers=WEB)
    assert done.status_code == 200, done.text
    return secret, done.json()["recovery_codes"]


def test_a_privileged_account_can_do_nothing_before_it_has_a_second_factor(
    client: TestClient,
    browser: TestClient,
    as_admin: dict[str, str],
    policy: Any,
    services: Services,
) -> None:
    client.post(
        f"{API}/users",
        headers=as_admin,
        json={
            "email": "root@example.com",
            "display_name": "Root",
            "role": "admin",
            "password": PASSWORD,
        },
    )
    assert policy(second_factor="privileged").status_code == 200
    login = {"email": "root@example.com", "password": PASSWORD}
    begun = browser.post(f"{API}/auth/login", json=login, headers=WEB)
    assert begun.json()["must_enroll"] is True
    refused = browser.get(f"{API}/users")
    assert (refused.status_code, refused.json()["error"]["code"]) == (
        403,
        "second_factor_setup_required",
    )
    # Somebody without such rights is not asked.
    viewer = client.post(
        f"{API}/auth/token", json={"email": "viewer@example.com", "password": PASSWORD}
    ).json()
    assert (
        client.get(
            f"{API}/auth/me", headers={"Authorization": f"Bearer {viewer['access_token']}"}
        ).json()["must_enroll"]
        is False
    )

    secret, recovery = enroll(browser)
    assert browser.get(f"{API}/users").status_code == 200
    again = TestClient(client.app)
    asked = again.post(f"{API}/auth/login", json=login, headers=WEB)
    assert (asked.status_code, asked.json()["error"]["code"]) == (401, "second_factor_required")
    code = code_at(secret, int(time.time()) // STEP + 1)
    assert (
        again.post(f"{API}/auth/login", json={**login, "code": code}, headers=WEB).status_code
        == 200
    )
    # The same code does not work twice, and neither does a recovery code.
    assert (
        again.post(f"{API}/auth/login", json={**login, "code": code}, headers=WEB).status_code
        == 401
    )
    assert (
        again.post(
            f"{API}/auth/login", json={**login, "code": recovery[0].lower()}, headers=WEB
        ).status_code
        == 200
    )
    assert (
        again.post(
            f"{API}/auth/login", json={**login, "code": recovery[0]}, headers=WEB
        ).status_code
        == 401
    )
    # It cannot be removed while the role needs it. An administrator can reset it.
    kept = again.post(
        f"{API}/auth/second-factor/remove",
        json={"password": PASSWORD, "code": recovery[1]},
        headers=WEB,
    )
    assert kept.status_code == 403
    services.pg.run("DELETE FROM auth_policy")
    services.platform.sign_in.forget()
    user = services.users.by_email("root@example.com")
    assert user
    assert (
        client.delete(f"{API}/users/{user.id}/second-factor", headers=as_admin).status_code == 204
    )
    assert again.get(f"{API}/auth/me").status_code == 401
    assert again.post(f"{API}/auth/login", json=login, headers=WEB).status_code == 200
    # The secret is not readable in the database.
    assert secret.hex() not in str(services.pg.all("SELECT * FROM user_factors"))


def test_wrong_codes_count_as_failed_sign_ins(
    client: TestClient, as_admin: dict[str, str], browser: TestClient
) -> None:
    client.post(
        f"{API}/users",
        headers=as_admin,
        json={
            "email": "codes@example.com",
            "display_name": "C",
            "role": "viewer",
            "password": PASSWORD,
        },
    )
    login = {"email": "codes@example.com", "password": PASSWORD}
    browser.post(f"{API}/auth/login", json=login, headers=WEB)
    enroll(browser)
    answers = [
        browser.post(f"{API}/auth/login", json={**login, "code": "000000"}, headers=WEB).status_code
        for _ in range(4)
    ]
    assert answers == [401, 401, 401, 429]


def test_the_second_factor_of_the_provider_counts_only_when_it_says_so(
    browser: TestClient, provider: Provider, policy: Any
) -> None:
    policy(sso=SSO, second_factor="privileged")
    person = {"sub": "s-5", "email": "five@example.com", "groups": ["soc-admins"]}
    sso(browser, provider, **person, amr=["pwd"])
    assert browser.get(f"{API}/auth/me").json()["must_enroll"] is True
    assert browser.get(f"{API}/users").status_code == 403
    sso(browser, provider, **person, amr=["pwd", "mfa"])
    assert browser.get(f"{API}/users").status_code == 200


# --- policy, sessions, tokens ---


def test_nobody_can_lock_everybody_out(
    policy: Any, browser: TestClient, provider: Provider
) -> None:
    assert policy(passwords="emergency").status_code == 400
    assert policy(passwords="emergency", sso=SSO).status_code == 400
    assert (
        policy(
            passwords="emergency", sso=SSO, emergency_accounts=["viewer@example.com"]
        ).status_code
        == 400
    )
    assert (
        policy(passwords="emergency", sso=SSO, emergency_accounts=["admin@example.com"]).status_code
        == 200
    )
    login = {"email": "viewer@example.com", "password": PASSWORD}
    assert browser.post(f"{API}/auth/login", json=login, headers=WEB).status_code == 401
    login["email"] = "admin@example.com"
    assert browser.post(f"{API}/auth/login", json=login, headers=WEB).status_code == 200
    entries = browser.get(f"{API}/audit", params={"action": "auth.emergency"}).json()["entries"]
    assert entries[0]["actor_email"] == "admin@example.com"


def test_sessions_end_by_idling_by_an_administrator_and_with_the_role(
    client: TestClient,
    browser: TestClient,
    as_admin: dict[str, str],
    policy: Any,
    services: Services,
) -> None:
    client.post(
        f"{API}/users",
        headers=as_admin,
        json={
            "email": "idle@example.com",
            "display_name": "I",
            "role": "analyst",
            "password": PASSWORD,
        },
    )
    user = services.users.by_email("idle@example.com")
    assert user
    policy(idle_minutes=10)
    login = {"email": "idle@example.com", "password": PASSWORD}
    browser.post(f"{API}/auth/login", json=login, headers=WEB)
    assert len(browser.get(f"{API}/auth/account").json()["sessions"]) == 1
    services.pg.run(
        "UPDATE sessions SET last_seen = now() - interval '11 minutes' WHERE user_id = %s",
        [user.id],
    )
    services.platform.sign_in.forget()
    assert browser.get(f"{API}/auth/me").status_code == 401
    browser.post(f"{API}/auth/login", json=login, headers=WEB)
    assert client.delete(f"{API}/users/{user.id}/sessions", headers=as_admin).status_code == 204
    assert browser.get(f"{API}/auth/me").status_code == 401
    browser.post(f"{API}/auth/login", json=login, headers=WEB)
    client.patch(f"{API}/users/{user.id}", headers=as_admin, json={"role": "viewer"})
    assert browser.get(f"{API}/auth/me").status_code == 401


def test_a_sensitive_change_needs_a_fresh_proof(
    client: TestClient, browser: TestClient, policy: Any, services: Services
) -> None:
    policy(proof_minutes=5)
    browser.post(
        f"{API}/auth/login", json={"email": "admin@example.com", "password": PASSWORD}, headers=WEB
    )
    new = {
        "email": "proof@example.com",
        "display_name": "P",
        "role": "viewer",
        "password": PASSWORD,
    }
    services.pg.run("UPDATE sessions SET proven_at = now() - interval '6 minutes'")
    services.platform.sign_in.forget()
    refused = browser.post(f"{API}/users", json=new, headers=WEB)
    assert (refused.status_code, refused.json()["error"]["code"]) == (403, "proof_required")
    assert browser.get(f"{API}/users").status_code == 200
    assert (
        browser.post(
            f"{API}/auth/prove", json={"password": "wrong password"}, headers=WEB
        ).status_code
        == 401
    )
    assert (
        browser.post(f"{API}/auth/prove", json={"password": PASSWORD}, headers=WEB).status_code
        == 204
    )
    assert browser.post(f"{API}/users", json=new, headers=WEB).status_code == 201


def test_a_token_has_only_its_rights_and_dies_alone(
    client: TestClient, as_admin: dict[str, str], services: Services
) -> None:
    refused = client.post(
        f"{API}/api-tokens",
        headers=as_admin,
        json={"name": "boss", "permissions": ["users:manage"]},
    )
    assert refused.status_code == 400
    made = client.post(
        f"{API}/api-tokens",
        headers=as_admin,
        json={"name": "Ticket system", "permissions": ["alerts:read"], "days": 30},
    )
    assert made.status_code == 201, made.text
    value = made.json()["value"]
    assert value.startswith("orik_default.")
    header = {"Authorization": f"Bearer {value}"}
    assert client.get(f"{API}/alerts", headers=header).status_code == 200
    assert client.get(f"{API}/cases", headers=header).status_code == 403
    assert client.get(f"{API}/users", headers=header).status_code == 403
    assert client.post(f"{API}/auth/second-factor", headers=header).status_code == 403
    assert value not in str(services.pg.all("SELECT * FROM api_tokens"))
    token = made.json()["token"]["id"]
    assert client.delete(f"{API}/api-tokens/{token}", headers=as_admin).status_code == 204
    assert client.get(f"{API}/alerts", headers=header).status_code == 401
    assert client.get(f"{API}/alerts", headers=as_admin).status_code == 200


def test_a_token_of_version_0_4_still_works(client: TestClient, services: Services) -> None:
    user = services.users.by_email("viewer@example.com")
    assert user
    token, _ = services.users.issue_token(user)
    header = {"Authorization": f"Bearer {token}"}
    assert client.get(f"{API}/auth/me", headers=header).status_code == 200
    assert client.post(f"{API}/auth/logout", headers=header).status_code == 204
    assert client.get(f"{API}/auth/me", headers=header).status_code == 401
