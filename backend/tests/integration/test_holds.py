"""Holds that outlive the retention, signed packages, archives and logs in object storage."""

import base64
import gzip
import importlib.util
import io
import json
import os
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.detector import Worker
from app.siem.inputs.storage import ObjectStorageInput
from app.siem.object_storage import S3, StorageError, WebHdfs
from tests.integration.conftest import PASSWORD, _headers

API = "/api/v1"
Headers = dict[str, str]
NOW = datetime.now(UTC)
VERIFY = Path(__file__).parents[3] / "scripts/verify_evidence.py"


def verifier() -> Any:
    spec = importlib.util.spec_from_file_location("verify_evidence", VERIFY)
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def second(client: TestClient, as_admin: Headers) -> Headers:
    email = f"second-{uuid4().hex[:6]}@example.com"
    client.post(f"{API}/users", headers=as_admin, json={
        "email": email, "display_name": "Second", "role": "admin", "password": PASSWORD})  # fmt: skip
    return _headers(client, email)


def send(client: TestClient, as_admin: Headers, user: str, count: int) -> None:
    key = client.post(f"{API}/sources", headers=as_admin, json={
        "name": f"Hold {uuid4().hex[:6]}", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    lines = [{"time": (datetime.now(UTC) - timedelta(minutes=5)).isoformat(), "user": user, "action": "logon",
              "message": f"number {n}"} for n in range(count)]  # fmt: skip
    assert client.post(f"{API}/logs", headers={"X-OriSOC-Key": key}, json=lines).status_code in (
        200,
        202,
    )


def test_a_hold_outlives_the_events(
    client: TestClient, as_admin: Headers, as_analyst: Headers, second: Headers, services: Services
) -> None:
    send(client, as_admin, "held-user", 30)
    send(client, as_admin, "other-user", 5)
    body = {"name": f"Matter {uuid4().hex[:4]}", "reason": "A letter of the court", "reference": "2027-17",
            "query": "user:held-user", "start": (NOW - timedelta(hours=1)).isoformat(),
            "end": (NOW + timedelta(days=2)).isoformat()}  # fmt: skip
    assert client.post(f"{API}/evidence/holds", headers=as_analyst, json=body).status_code == 403
    made = client.post(f"{API}/evidence/holds", headers=as_admin, json=body)
    assert made.status_code == 201, made.text
    hold = made.json()
    assert hold["events"] == 30

    # Events that arrive later are added, and the others are not added twice.
    send(client, as_admin, "held-user", 4)
    worker = Worker(services.settings, services.db, services.pg)
    assert worker.holds.follow() == 4
    assert worker.holds.follow() == 0

    path = f"{API}/evidence/holds/{hold['id']}"
    events = client.get(f"{path}/events", headers=as_admin).json()
    assert len(events) == 34
    assert {e["user"] for e in events} == {"held-user"}
    verdict = client.post(f"{path}/verify", headers=as_admin).json()
    assert verdict["is_intact"], verdict

    # Nobody releases it alone.
    assert (
        client.post(
            f"{path}/release/decision", headers=as_admin, json={"approve": True}
        ).status_code
        == 409
    )
    client.post(f"{path}/release", headers=as_admin, json={"why": "The matter is closed"})
    alone = client.post(f"{path}/release/decision", headers=as_admin, json={"approve": True})
    assert alone.status_code == 403
    released = client.post(
        f"{path}/release/decision", headers=second, json={"approve": True}
    ).json()
    assert released["status"] == "released"
    custody = client.get(
        f"{API}/evidence/custody?subject=hold:{hold['id']}", headers=as_admin
    ).json()
    assert custody["is_intact"]
    assert [e["step"] for e in custody["log"]] == ["released", "release_asked", "verified", "copied", "copied",
                                                  "created"]  # fmt: skip


def test_changes_of_held_events_show(
    client: TestClient, as_admin: Headers, services: Services, admin: Any
) -> None:
    send(client, as_admin, "tampered", 10)
    body = {"name": f"Tamper {uuid4().hex[:4]}", "reason": "A letter of the court", "reference": "1",
            "query": "user:tampered", "start": (NOW - timedelta(hours=1)).isoformat(),
            "end": (NOW + timedelta(hours=1)).isoformat()}  # fmt: skip
    hold = client.post(f"{API}/evidence/holds", headers=as_admin, json=body).json()
    path = f"{API}/evidence/holds/{hold['id']}"
    table = f"{services.db.analytics}.held_events"
    # The retention of the log ends, with the rights of the owner of the database.
    admin.command(f"ALTER TABLE {services.db.analytics}.security_events DELETE WHERE user = 'tampered'",
                  settings={"mutations_sync": 2})  # fmt: skip
    assert len(client.get(f"{path}/events", headers=as_admin).json()) == 10
    assert client.post(f"{path}/verify", headers=as_admin).json()["is_intact"]
    admin.command(f"ALTER TABLE {table} UPDATE record = replaceOne(record, 'number 3', 'number 9') "
                  f"WHERE hold_id = '{hold['id']}'", settings={"mutations_sync": 2})  # fmt: skip
    found = client.post(f"{path}/verify", headers=as_admin).json()
    assert not found["is_intact"]
    assert "changed" in found["problems"][0]
    admin.command(f"ALTER TABLE {table} DELETE WHERE hold_id = '{hold['id']}' AND position(record, 'number 5') > 0",
                  settings={"mutations_sync": 2})  # fmt: skip
    found = client.post(f"{path}/verify", headers=as_admin).json()
    assert "9 of 10" in found["problems"][0]
    with pytest.raises(Exception, match="rejected"):
        services.pg.run("UPDATE custody_log SET actor = 'somebody'")


@pytest.fixture
def package(client: TestClient, as_admin: Headers) -> tuple[bytes, str, str]:
    case = client.post(f"{API}/cases", headers=as_admin, json={"title": "Signed"}).json()["id"]
    done = client.get(f"{API}/cases/{case}/package", headers=as_admin)
    assert done.status_code == 200, done.text
    return (
        done.content,
        client.get(f"{API}/evidence/keys", headers=as_admin).json()[0]["public_key"],
        case,
    )


def test_a_package_can_be_checked_without_orisoc(
    package: tuple[bytes, str, str], tmp_path: Path
) -> None:
    content, key, _ = package
    tool, file = verifier(), tmp_path / "package.zip"
    file.write_bytes(content)
    public = base64.b64decode(key)
    assert tool.check(file, public) == []
    assert tool.check(file, Ed25519PrivateKey.generate().public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)) != []  # fmt: skip
    for change, words in (
        ("replace", "was changed"),
        ("remove", "is missing"),
        ("add", "not in the signed"),
    ):
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(content)) as old, zipfile.ZipFile(out, "w") as new:
            for name in old.namelist():
                data = old.read(name)
                if name == "case.json" and change == "replace":
                    data = data.replace(b"Signed", b"Forged")
                if name == "case.json" and change == "remove":
                    continue
                new.writestr(name, data)
            if change == "add":
                new.writestr("more.txt", "x")
        file.write_bytes(out.getvalue())
        assert words in " ".join(tool.check(file, public)), change


def test_the_verifier_agrees_with_another_library() -> None:
    tool = verifier()
    for size in (0, 1, 1000):
        key, message = Ed25519PrivateKey.generate(), os.urandom(size)
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        signature = key.sign(message)
        assert tool.is_signed(public, message, signature)
        assert not tool.is_signed(public, message + b"x", signature)
        broken = bytes([signature[0] ^ 1]) + signature[1:]
        assert not tool.is_signed(public, message, broken)


# --- storage -------------------------------------------------------------------------------------

STORAGE = os.environ.get("TEST_S3_ENDPOINT", "http://127.0.0.1:18333")


@pytest.fixture
def bucket() -> str:
    name = f"test-{uuid4().hex[:8]}"
    store = S3(STORAGE, name, "us-east-1", "test-key", "test-secret-key")
    try:
        store._request("PUT", headers={"x-amz-bucket-object-lock-enabled": "true"})
    except StorageError:
        pytest.skip("there is no object storage to test with (TEST_S3_ENDPOINT)")
    return name


def test_an_archive_that_nobody_can_change(
    client: TestClient,
    as_admin: Headers,
    services: Services,
    bucket: str,
    package: tuple[bytes, str, str],
) -> None:
    client.put(f"{API}/credentials/archive", headers=as_admin, json={"value": "test-secret-key"})
    body = {"name": bucket, "endpoint": STORAGE, "bucket": bucket, "username": "test-key",
            "credential": "archive", "keep_days": 1}  # fmt: skip
    target = client.post(f"{API}/evidence/archives/targets", headers=as_admin, json=body).json()
    path, ask = f"{API}/evidence/archives/cases/{package[2]}", {"target_id": target["id"]}
    assert client.post(path, headers=as_admin, json=ask).status_code == 400, "it is off at first"
    client.put(
        f"{API}/evidence/archives/targets/{target['id']}",
        headers=as_admin,
        json={**body, "is_enabled": True},
    )
    made = client.post(path, headers=as_admin, json=ask)
    assert made.status_code == 201, made.text
    assert made.json()["is_locked"] is True
    store = S3(STORAGE, bucket, "us-east-1", "test-key", "test-secret-key")
    listed = store.list()
    assert [o.key for o in listed] == [made.json()["object"]]
    checked = client.post(
        f"{API}/evidence/archives/{made.json()['id']}/verify", headers=as_admin
    ).json()
    assert checked["verdict"] == "intact"
    wrong = S3(STORAGE, bucket, "us-east-1", "test-key", "another-secret")
    with pytest.raises(StorageError, match="403"):
        wrong.list()


class Here:
    """What an input gets from the server."""

    def secret(self, _: str) -> str:
        return "test-secret-key"


@pytest.mark.parametrize("order", ["name", "time"])
def test_logs_in_object_storage(bucket: str, order: str, monkeypatch: pytest.MonkeyPatch) -> None:
    store = S3(STORAGE, bucket, "us-east-1", "test-key", "test-secret-key")
    lines = b"\n".join(json.dumps({"n": n}).encode() for n in range(25))
    store.put("logs/2027/01/a.json.gz", gzip.compress(lines))
    store.put("logs/2027/01/b.json", b'{"n": 100}\n')
    store.put("logs/2027/01/c.txt", b"not for us")
    store.put("logs/2027/01/d.json.gz", b"\x1f\x8bbroken")
    monkeypatch.setattr("app.siem.inputs.storage.AT_ONCE", 10)
    settings = ObjectStorageInput.Settings(
        endpoint=STORAGE,
        bucket=bucket,
        prefix="logs/",
        key_id="test-key",
        secret_file="s3",
        order=order,
    )
    source, position, found, refused = ObjectStorageInput(settings, Here()), {}, [], 0  # type: ignore[arg-type,var-annotated]
    for _ in range(12):
        part = source.fetch(json.loads(json.dumps(position)))
        found += [r["n"] for r in part.records if isinstance(r, dict) and "n" in r]
        refused += part.refused
        position = part.position
        if not part.more:
            break
    assert sorted(found) == [*range(25), 100]
    assert refused == 1
    store.put("logs/2027/01/e.json", b'{"n": 101}\n')
    assert [r["n"] for r in source.fetch(position).records] == [101]  # type: ignore[index]


def test_the_signature_of_a_request() -> None:
    """The example of the public documentation of Signature Version 4 (GET with a range)."""
    sent: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200)

    store = S3("https://examplebucket.s3.amazonaws.com", "x", "us-east-1", "AKIAIOSFODNN7EXAMPLE",
               "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", transport=httpx.MockTransport(answer),
               now=lambda: datetime(2013, 5, 24, tzinfo=UTC))  # fmt: skip
    store.get("test.txt", 0, 10)
    header = sent[0].headers["authorization"]
    assert "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request" in header
    assert "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date" in header
    with pytest.raises(StorageError, match="refused"):
        S3("https://s.example", "x", "r", "a", "b", transport=httpx.MockTransport(
            lambda _: httpx.Response(307, headers={"location": "https://other.example"}))).get("a")  # fmt: skip


def test_hdfs_in_two_steps() -> None:
    files: dict[str, bytes] = {}

    def answer(r: httpx.Request) -> httpx.Response:
        operation = r.url.params.get("op")
        if r.url.host == "data":
            if r.method == "PUT":
                files[r.url.path] = r.content
                return httpx.Response(201)
            return httpx.Response(200, content=files[r.url.path])
        if operation in ("CREATE", "OPEN"):
            return httpx.Response(200, json={"Location": f"https://data:9865{r.url.path}"})
        return httpx.Response(200, json={"FileStatus": {"length": len(files[r.url.path])}})

    store = WebHdfs("https://name:9871", "archive", "orisoc", transport=httpx.MockTransport(answer))
    store.put("a/b.zip", b"content")
    assert (store.get("a/b.zip"), store.size("a/b.zip")) == (b"content", 7)
    plain = WebHdfs("https://name:9871", "archive", "orisoc", transport=httpx.MockTransport(
        lambda _: httpx.Response(200, json={"Location": "http://data:9864/x"})))  # fmt: skip
    with pytest.raises(StorageError, match="without encryption"):
        plain.put("a", b"x")
