"""Directory, SAML and passkeys. The directory is a real OpenLDAP when TEST_LDAP is set, the identity
provider signs with a key of this test, and the passkey is a device that this test plays."""

import base64
import hashlib
import json
import os
import re
import zlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from lxml import etree
from signxml import XMLSigner, methods

from app.api.deps import Services
from tests.integration.conftest import PASSWORD

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("auth_policy", "user_identities", "passkeys", "login_states"):
        services.pg.run(f"DELETE FROM {table}")
    services.platform.sign_in.forget()


def policy(client: TestClient, as_admin: Headers, **values: Any) -> None:
    saved = client.put(f"{API}/auth-policy", headers=as_admin, json=values)
    assert saved.status_code == 200, saved.text


# --- directory -----------------------------------------------------------------------------------

LDAP = os.environ.get("TEST_LDAP", "ldap://127.0.0.1:18389")
DIRECTORY = {
    "is_enabled": True, "address": LDAP, "bind_dn": "cn=admin,dc=corp,dc=example", "credential": "ldap",
    "base_dn": "dc=corp,dc=example", "create_users": True,
    "roles": [{"group": "cn=soc,ou=groups,dc=corp,dc=example", "role": "analyst"}],
}  # fmt: skip


@pytest.fixture
def directory(client: TestClient, as_admin: Headers) -> None:
    import socket

    parts = urlsplit(LDAP)
    try:
        socket.create_connection((parts.hostname or "", parts.port or 389), timeout=1).close()
    except OSError:
        pytest.skip("there is no directory to test with (TEST_LDAP)")
    client.put(f"{API}/credentials/ldap", headers=as_admin, json={"value": "ldap-admin"})
    policy(client, as_admin, directory=DIRECTORY)


@pytest.mark.usefixtures("directory")
def test_a_sign_in_with_the_directory(client: TestClient, services: Services) -> None:
    def sign_in(email: str, password: str) -> Any:
        return client.post(
            f"{API}/auth/token", json={"email": email, "password": password, "method": "directory"}
        )

    assert client.get(f"{API}/auth/options").json()["directory"] == "Company directory"
    good = sign_in("lena@corp.example", "lena-password-1")
    assert good.status_code == 200, good.text
    me = client.get(
        f"{API}/auth/me", headers={"Authorization": f"Bearer {good.json()['access_token']}"}
    ).json()
    assert (me["user"]["email"], me["user"]["role"]) == ("lena@corp.example", "analyst")
    wrong = [("lena@corp.example", "wrong"), ("lena@corp.example", "  "),
             ("nobody@corp.example", "x"), ("*", "lena-password-1"), ("lena*)(uid=*", "lena-password-1")]  # fmt: skip
    for email, password in wrong:
        assert sign_in(email, password).status_code == 401, email
    no_group = sign_in("omid@corp.example", "omid-password-1")
    assert no_group.status_code == 401
    assert "groups" in no_group.text
    # The password of the directory opens nothing as an account of OriSOC.
    assert client.post(f"{API}/auth/token", json={
        "email": "lena@corp.example", "password": "lena-password-1"}).status_code in (401, 429)  # fmt: skip


@pytest.mark.usefixtures("directory")
def test_an_email_alone_connects_nothing(client: TestClient, as_admin: Headers) -> None:
    made = client.post(f"{API}/users", headers=as_admin, json={
        "email": "omid@corp.example", "display_name": "Omid", "role": "admin", "password": PASSWORD})  # fmt: skip
    assert made.status_code == 201
    policy(client, as_admin, directory={**DIRECTORY, "user_filter": "(mail={login})", "group_attribute": "cn",
                                        "roles": [{"group": "Omid (Night)", "role": "viewer"}]})  # fmt: skip
    login = {"email": "omid@corp.example", "password": "omid-password-1", "method": "directory"}
    assert client.post(f"{API}/auth/token", json=login).status_code == 401
    own = client.post(
        f"{API}/auth/token", json={"email": "omid@corp.example", "password": PASSWORD}
    ).json()
    mine = {"Authorization": f"Bearer {own['access_token']}"}
    link = {"login": "omid@corp.example", "password": "omid-password-1"}
    assert (
        client.post(
            f"{API}/auth/directory/link", headers=mine, json={**link, "password": "x"}
        ).status_code
        == 401
    )
    assert client.post(f"{API}/auth/directory/link", headers=mine, json=link).status_code == 204
    assert client.post(f"{API}/auth/token", json=login).status_code == 200


def test_settings_of_a_directory(client: TestClient, as_admin: Headers) -> None:
    for values in (
        {"address": "http://x"},
        {"user_filter": "(mail=*)"},
        {"ca_file": "../../etc/passwd"},
    ):
        bad = client.put(
            f"{API}/auth-policy", headers=as_admin, json={"directory": {**DIRECTORY, **values}}
        )
        assert bad.status_code == 422, values
    empty = {"directory": {"is_enabled": True}}
    assert client.put(f"{API}/auth-policy", headers=as_admin, json=empty).status_code == 400


# --- SAML ----------------------------------------------------------------------------------------

IDP = "https://idp.example/metadata"


def make_key(name: str) -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256()))  # fmt: skip
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()), cert.public_bytes(serialization.Encoding.PEM))  # fmt: skip


KEY, CERT = make_key("idp")
OTHER_KEY, OTHER_CERT = make_key("other")


def assertion(request_id: str, acs: str, audience: str, **changes: Any) -> Any:
    now = datetime.now(UTC)
    v = {"issuer": IDP, "name": "u-77", "email": "sara@corp.example", "group": "soc", "audience": audience,
         "recipient": acs, "answers": request_id, "end": now + timedelta(minutes=5),
         "begin": now - timedelta(minutes=1), **changes}  # fmt: skip
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    return etree.fromstring(f"""<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{uuid4().hex}"
 Version="2.0" IssueInstant="{now:{stamp}}"><a:Issuer>{v["issuer"]}</a:Issuer><a:Subject><a:NameID>{v["name"]}</a:NameID>
<a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData
 InResponseTo="{v["answers"]}" Recipient="{v["recipient"]}" NotOnOrAfter="{v["end"]:{stamp}}"/></a:SubjectConfirmation>
</a:Subject><a:Conditions NotBefore="{v["begin"]:{stamp}}" NotOnOrAfter="{v["end"]:{stamp}}"><a:AudienceRestriction>
<a:Audience>{v["audience"]}</a:Audience></a:AudienceRestriction></a:Conditions><a:AttributeStatement>
<a:Attribute Name="email"><a:AttributeValue>{v["email"]}</a:AttributeValue></a:Attribute>
<a:Attribute Name="groups"><a:AttributeValue>{v["group"]}</a:AttributeValue></a:Attribute></a:AttributeStatement>
</a:Assertion>""")


def sign(element: Any, key: bytes = KEY, cert: bytes = CERT) -> Any:
    signer = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                       c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")  # fmt: skip
    return signer.sign(
        element, key=key, cert=cert, reference_uri=element.get("ID"), id_attribute="ID"
    )


def response_of(*inside: Any, status: str = "Success") -> str:
    root = etree.fromstring(
        '<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0"><p:Status>'
        f'<p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:{status}"/></p:Status></p:Response>')  # fmt: skip
    for item in inside:
        root.append(item)
    return base64.b64encode(etree.tostring(root)).decode()


@pytest.fixture
def saml(client: TestClient, as_admin: Headers, services: Services) -> Any:
    policy(client, as_admin, saml={
        "is_enabled": True, "entity_id": IDP, "sign_in_url": "https://idp.example/sso", "certificate": CERT.decode(),
        "roles": [{"group": "soc", "role": "analyst"}], "create_users": True})  # fmt: skip

    def begin() -> tuple[str, str]:
        sent = client.get(f"{API}/auth/saml/start", follow_redirects=False)
        assert sent.status_code == 303, sent.text
        query = parse_qs(urlsplit(sent.headers["location"]).query)
        request = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
        cookie = sent.headers["set-cookie"]
        assert "SameSite=none" in cookie
        assert "Secure" in cookie
        found = re.search(r'ID="([^"]+)"', request)
        assert found
        return query["RelayState"][0], found[1]

    return begin


def answer(client: TestClient, state: str, message: str, cookie: str | None = None) -> str:
    client.cookies.clear()
    done = client.post(f"{API}/auth/saml/acs", data={"SAMLResponse": message, "RelayState": state},
                       headers={"Cookie": f"orisoc_saml={state if cookie is None else cookie}"},
                       follow_redirects=False)  # fmt: skip
    assert done.status_code == 303, done.text
    client.cookies.clear()
    return done.headers["location"] + (
        " signed in" if "orisoc_session=" in done.headers.get("set-cookie", "") else ""
    )


def test_a_sign_in_with_saml(client: TestClient, services: Services, saml: Any) -> None:
    service = services.platform.saml
    state, request = saml()
    message = response_of(sign(assertion(request, service.acs, service.entity_id)))
    assert answer(client, state, message) == "/ signed in"
    user = services.users.by_email("sara@corp.example")
    assert user
    assert user.role == "analyst"
    assert "error" in answer(client, state, message), "an answer works once"
    assert service.entity_id in client.get(f"{API}/auth/saml/metadata").text


@pytest.mark.parametrize(
    "change",
    [{"audience": "https://other.example"}, {"recipient": "https://other.example/acs"}, {"answers": "_another"},
     {"issuer": "https://evil.example"}, {"end": datetime(2020, 1, 1, tzinfo=UTC)},
     {"begin": datetime(2090, 1, 1, tzinfo=UTC)}, {"group": "nobody"}, {"name": ""}],
)  # fmt: skip
def test_answers_that_do_not_fit(
    client: TestClient, services: Services, saml: Any, change: dict[str, Any]
) -> None:
    service = services.platform.saml
    state, request = saml()
    values = dict(change)
    audience = values.pop("audience", service.entity_id)
    message = response_of(sign(assertion(request, service.acs, audience, **values)))
    assert "sign_in_error" in answer(client, state, message)


def test_forged_answers(client: TestClient, services: Services, saml: Any) -> None:
    service = services.platform.saml

    def fresh(**changes: Any) -> tuple[str, Any]:
        state, request = saml()
        return state, assertion(request, service.acs, service.entity_id, **changes)

    state, plain = fresh()
    assert "error" in answer(client, state, response_of(plain)), "not signed"
    state, plain = fresh()
    assert "error" in answer(client, state, response_of(sign(plain, OTHER_KEY, OTHER_CERT))), (
        "another key"
    )
    state, plain = fresh()
    signed = etree.tostring(sign(plain)).replace(b"sara@corp.example", b"admin@example.com")
    assert "error" in answer(client, state, response_of(etree.fromstring(signed))), (
        "changed after the signature"
    )

    # A signed assertion of somebody, with a forged one beside or around it.
    state, plain = fresh()
    forged = etree.fromstring(etree.tostring(plain).replace(b"sara@", b"boss@"))
    good = sign(plain)
    for inside in ((forged, good), (good, forged)):
        result = answer(
            client, state, response_of(*[etree.fromstring(etree.tostring(i)) for i in inside])
        )
        assert services.users.by_email("boss@corp.example") is None
        assert result in ("/ signed in",) or "error" in result
        state, plain = fresh()
        good, forged = (
            sign(plain),
            etree.fromstring(etree.tostring(plain).replace(b"sara@", b"boss@")),
        )

    state, plain = fresh()
    message = response_of(sign(plain))
    assert "another%20browser" in answer(client, state, message, cookie="default.other")
    bomb = base64.b64encode(
        b'<!DOCTYPE x [<!ENTITY a "b">]><p:Response xmlns:p="x">&a;</p:Response>'
    ).decode()
    state, _ = fresh()
    assert "error" in answer(client, state, bomb)
    state, plain = fresh()
    assert "error" in answer(client, state, response_of(sign(plain), status="Responder"))


# --- passkeys ------------------------------------------------------------------------------------


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Device:
    """A device with one key, as a browser shows it to a page."""

    def __init__(self, origin: str, host: str) -> None:
        self.origin, self.host = origin, host
        self.key, self.id, self.count = ec.generate_private_key(ec.SECP256R1()), os.urandom(32), 0
        self.verified = True

    def _client(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        ).encode()

    def _data(self, extra: bytes = b"", flags: int = 0) -> bytes:
        self.count += 1
        flags |= 0x01 | (0x04 if self.verified else 0)
        return (
            hashlib.sha256(self.host.encode()).digest()
            + bytes([flags])
            + self.count.to_bytes(4, "big")
            + extra
        )

    def register(self, options: dict[str, Any]) -> dict[str, Any]:
        numbers = self.key.public_key().public_numbers()
        public = cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )
        extra = b"\0" * 16 + len(self.id).to_bytes(2, "big") + self.id + public
        found = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._data(extra, 0x40)})
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": {
            "clientDataJSON": b64(self._client("webauthn.create", options["challenge"])),
            "attestationObject": b64(found)}}  # fmt: skip

    def sign_in(self, options: dict[str, Any]) -> dict[str, Any]:
        client, data = self._client("webauthn.get", options["challenge"]), self._data()
        signature = self.key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": {
            "clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(signature)}}  # fmt: skip


@pytest.fixture
def device(client: TestClient, as_analyst: Headers, services: Services) -> Device:
    found = Device(services.platform.passkeys.origin, services.platform.passkeys.host)
    begin = f"{API}/auth/passkeys/begin"
    assert client.post(begin, headers=as_analyst, json={"password": "wrong"}).status_code == 401
    asked = client.post(begin, headers=as_analyst, json={"password": PASSWORD}).json()
    made = client.post(f"{API}/auth/passkeys", headers=as_analyst, json={
        "state": asked["state"], "name": "Phone", "answer": found.register(asked["options"])})  # fmt: skip
    assert made.status_code == 201, made.text
    return found


def test_a_sign_in_with_a_passkey(
    client: TestClient, as_analyst: Headers, as_admin: Headers, services: Services, device: Device
) -> None:
    def ask() -> dict[str, Any]:
        found: dict[str, Any] = client.post(f"{API}/auth/passkey/begin").json()
        return found

    def finish(state: str, answer: dict[str, Any]) -> Any:
        done = client.post(f"{API}/auth/passkey/finish", json={"state": state, "answer": answer})
        client.cookies.clear()
        return done

    asked = ask()
    answer = device.sign_in(asked["options"])
    done = finish(asked["state"], answer)
    assert done.status_code == 200, done.text
    assert done.json()["user"]["email"] == "analyst@example.com"
    assert finish(asked["state"], answer).status_code == 401, "once"

    asked = ask()
    assert finish(asked["state"], answer).status_code == 401, "the answer to another question"
    device.verified = False
    asked = ask()
    assert finish(asked["state"], device.sign_in(asked["options"])).status_code == 401, (
        "no PIN and no finger"
    )
    device.verified = True
    origin, device.origin = device.origin, "https://orisoc.evil.example"
    asked = ask()
    assert finish(asked["state"], device.sign_in(asked["options"])).status_code == 401, (
        "a copy of the page"
    )
    device.origin = origin
    copy, device.count = device.count, 0
    asked = ask()
    assert finish(asked["state"], device.sign_in(asked["options"])).status_code == 401, (
        "a copied key counts back"
    )
    device.count = copy
    listed = client.get(f"{API}/auth/passkeys", headers=as_analyst).json()
    assert [k["name"] for k in listed] == ["Phone"]
    assert (
        client.delete(f"{API}/auth/passkeys/{listed[0]['id']}", headers=as_admin).status_code == 404
    )
    assert (
        client.delete(f"{API}/auth/passkeys/{listed[0]['id']}", headers=as_analyst).status_code
        == 204
    )
    asked = ask()
    assert finish(asked["state"], device.sign_in(asked["options"])).status_code == 401
