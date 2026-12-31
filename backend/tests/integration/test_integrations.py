"""Managing integrations: catalog, credentials, connection tests, webhooks, HEC and health."""

import base64
import hmac
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.core.config import InputSettings, Settings
from app.core.errors import BadRequestError
from app.siem.inputs.runner import InputRunners
from tests.integration.conftest import ACCOUNTS, count

API = "/api/v1"
Headers = dict[str, str]
KEY = "integration-credentials-key-0123456789"


@pytest.fixture(scope="module")
def settings(settings: Settings) -> Settings:
    from pydantic import SecretStr

    return settings.model_copy(update={"credentials_key": SecretStr(KEY)})


class Api(BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self) -> None:
        login = self.headers.get("Authorization", "")
        self.seen.append(login)
        good = login == "Bearer first"
        rows = [{"id": 1, "src_ip": "203.0.113.7", "user": "bob", "event": "login failed"}]
        data = json.dumps(rows if good else {}).encode()
        self.send_response(200 if good else 401)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def product() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/events"
    server.shutdown()


@pytest.fixture
def running(client: TestClient, tmp_path: Path) -> Iterator[InputRunners]:
    """The real service "inputs", with its thread for connection tests."""
    for part in ("secrets", "import"):
        (tmp_path / part / "default").mkdir(parents=True)
    found = InputRunners(
        InputSettings(
            **ACCOUNTS, credentials_key=KEY, secrets_dir=tmp_path / "secrets",
            import_dir=tmp_path / "import", plugins_dir=tmp_path,
        )
    )  # fmt: skip
    thread = threading.Thread(target=found.run, daemon=True)
    thread.start()
    yield found
    found.stop.set()
    thread.join(20)


# --- credentials -----------------------------------------------------------------------------


def test_credentials_are_encrypted_and_never_returned(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    body = {"value": "Bearer very-secret", "description": "Portal"}
    assert client.put(f"{API}/credentials/portal", json=body, headers=as_analyst).status_code == 403
    saved = client.put(f"{API}/credentials/portal", json=body, headers=as_admin)
    assert saved.status_code == 200, saved.text
    everything = saved.text + client.get(f"{API}/credentials", headers=as_analyst).text
    assert "very-secret" not in everything
    row = services.pg.one("SELECT sealed FROM credentials WHERE name = 'portal'")
    assert row
    assert b"very-secret" not in bytes(row["sealed"])
    assert services.credentials.value("portal") == "Bearer very-secret"
    # Copied to another name, it cannot be opened.
    services.pg.run("INSERT INTO credentials (name, sealed, updated_by) VALUES ('copy', %s, 'x')",
                    [row["sealed"]])  # fmt: skip
    with pytest.raises(BadRequestError, match="another CREDENTIALS_KEY"):
        services.credentials.value("copy")
    assert client.delete(f"{API}/credentials/copy", headers=as_admin).status_code == 204
    assert client.put(f"{API}/credentials/..%2Fx", json=body, headers=as_admin).status_code >= 400
    assert client.put(f"{API}/credentials/a b", json=body, headers=as_admin).status_code == 400


def test_a_used_credential_cannot_be_deleted(client: TestClient, as_admin: Headers) -> None:
    client.put(f"{API}/credentials/in-use", json={"value": "x"}, headers=as_admin)
    made = client.post(
        f"{API}/inputs", headers=as_admin,
        json={"name": "Uses it", "kind": "http", "is_enabled": False, "integration": "okta-system-log",
              "settings": {"url": "https://api.example.com/x", "auth_file": "in-use"}},
    )  # fmt: skip
    assert made.status_code == 201, made.text
    listed = client.get(f"{API}/credentials", headers=as_admin).json()
    assert next(c for c in listed if c["name"] == "in-use")["used_by"] == ["Uses it"]
    refused = client.delete(f"{API}/credentials/in-use", headers=as_admin)
    assert refused.status_code == 409
    assert "Uses it" in refused.json()["error"]["message"]
    client.delete(f"{API}/inputs/{made.json()['id']}", headers=as_admin)
    assert client.delete(f"{API}/credentials/in-use", headers=as_admin).status_code == 204


# --- catalog ---------------------------------------------------------------------------------


def test_catalog_can_be_searched_and_filtered(
    client: TestClient, as_analyst: Headers, as_viewer: Headers
) -> None:
    url = f"{API}/integrations/catalog"
    assert client.get(url, headers=as_viewer).status_code == 403
    everything = client.get(url, headers=as_analyst).json()
    assert len(everything["entries"]) == everything["numbers"]["entries"] >= 350
    names = [
        e["product"]
        for e in client.get(f"{url}?search=okta log", headers=as_analyst).json()["entries"]
    ]
    assert "System Log" in names
    waf = client.get(f"{url}?category=waf&way=syslog&format=cef", headers=as_analyst).json()[
        "entries"
    ]
    assert waf
    assert all(
        e["category"] == "waf" and "syslog" in e["via"] and "CEF" in e["format"] for e in waf
    )
    planned = client.get(f"{url}?status=planned", headers=as_analyst).json()["entries"]
    assert [e["support"] for e in planned] == ["planned"]
    entry = client.get(f"{url}/crowdstrike-falcon-alerts", headers=as_analyst).json()
    assert entry["preset"]["ask"]["client_id"] == "Client ID"
    assert entry["ways"][0]["input"] == "http"
    assert entry["normalizers"][0]["samples"]
    assert client.get(f"{url}/nothing", headers=as_analyst).status_code == 404
    listed = client.get(f"{API}/integrations/normalizers", headers=as_analyst).json()
    assert len(listed) >= 120


def test_preset_gives_settings(client: TestClient, as_analyst: Headers) -> None:
    url = f"{API}/integrations/presets"
    body = {"answers": {"domain": "corp.okta.com"}, "credential": "okta"}
    made = client.post(f"{url}/okta-system-log/settings", json=body, headers=as_analyst).json()
    assert made["kind"] == "http"
    assert made["settings"]["url"] == "https://corp.okta.com/api/v1/logs"
    assert made["settings"]["auth_file"] == "okta"
    assert (
        client.post(f"{url}/okta-system-log/settings", json={}, headers=as_analyst).status_code
        == 400
    )
    assert client.post(f"{url}/nothing/settings", json={}, headers=as_analyst).status_code == 404


# --- connection tests and the running service ------------------------------------------------


def _test(client: TestClient, headers: Headers, kind: str, **settings: Any) -> dict[str, Any]:
    started = client.post(
        f"{API}/inputs/test", json={"kind": kind, "settings": settings}, headers=headers
    )
    assert started.status_code == 202, started.text
    for _ in range(60):
        found: dict[str, Any] = client.get(
            f"{API}/inputs/tests/{started.json()['id']}", headers=headers
        ).json()
        if found["status"] in ("ok", "failed"):
            return found
        time.sleep(0.5)
    raise AssertionError("no answer")


def test_from_connection_test_to_health(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services,
    running: InputRunners, product: str,
) -> None:  # fmt: skip
    body = {"kind": "http", "settings": {"url": product}}
    assert client.post(f"{API}/inputs/test", json=body, headers=as_analyst).status_code == 403

    settings = {"url": product, "auth_file": "product", "id_field": "id", "retries": 0}
    missing = _test(client, as_admin, "http", **settings)
    assert (missing["status"], missing["result"]["error_kind"]) == ("failed", "config")
    client.put(f"{API}/credentials/product", json={"value": "Bearer wrong"}, headers=as_admin)
    refused = _test(client, as_admin, "http", **settings)
    assert refused["result"]["error_kind"] == "auth"
    assert "wrong" not in json.dumps(refused["result"])
    client.put(f"{API}/credentials/product", json={"value": "Bearer first"}, headers=as_admin)
    good = _test(client, as_admin, "http", **settings)
    assert good["status"] == "ok", good
    assert good["result"]["preview"][0]["src_ip"] == "203.0.113.7"
    assert good["result"]["preview"][0]["action"] == "logon"
    silent = _test(client, as_admin, "kafka", brokers=["127.0.0.1:9"], topic="logs")
    assert silent["result"]["error_kind"] == "network", silent

    name = f"Product {uuid4().hex[:6]}"
    made = client.post(f"{API}/inputs", headers=as_admin, json={
        "name": name, "kind": "http", "settings": {**settings, "interval_seconds": 5},
        "integration": "any-web-api-with-json"}).json()  # fmt: skip

    def instance() -> dict[str, Any]:
        listed = client.get(f"{API}/integrations", headers=as_analyst).json()
        found: dict[str, Any] = next(i for i in listed if i["name"] == name)
        return found

    def wait_for(state: str) -> dict[str, Any]:
        for _ in range(60):
            if (found := instance())["state"] == state:
                return found
            time.sleep(0.5)
        raise AssertionError(instance())

    active = wait_for("active")
    for _ in range(20):  # the batch is stored a moment after the input has read it
        if active["events_24h"]:
            break
        time.sleep(0.5)
        active = instance()
    assert (active["health"], active["events_24h"], active["vendor"]) == ("good", 1, "Any")
    assert active["last_data"]
    assert active["delay_seconds"] is not None
    # The password changes at the product. The console says so without a look into the containers.
    client.put(f"{API}/credentials/product", json={"value": "Bearer old"}, headers=as_admin)
    failed = wait_for("failed")
    assert (failed["error_kind"], failed["health"]) == ("auth", "bad")
    assert failed["last_success"], "it is known when it worked for the last time"
    problems = client.get(f"{API}/integrations/problems?subject={name}", headers=as_analyst).json()
    assert problems[0]["kind"] == "auth"
    overview = client.get(f"{API}/integrations/overview", headers=as_analyst).json()
    assert overview["states"]["failed"] >= 1
    assert overview["problems_24h"]["auth"] >= 1
    assert overview["events_24h"] >= 1
    assert client.delete(f"{API}/inputs/{made['id']}", headers=as_admin).status_code == 204


# --- webhooks and the event collector --------------------------------------------------------


def _source(client: TestClient, headers: Headers, **more: Any) -> tuple[str, str]:
    name = f"Hook {uuid4().hex[:6]}"
    made = client.post(
        f"{API}/sources", json={"name": name, "transport": "http", **more}, headers=headers
    )
    assert made.status_code == 201, made.text
    return name, made.json()["key"]


def test_webhook_without_and_with_a_signature(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    body = json.dumps({"event": "login failed", "user": "eve", "src_ip": "203.0.113.7"})
    name, key = _source(client, as_admin)
    assert client.post(f"{API}/hooks/{key}", content=body).status_code == 200
    assert client.post(f"{API}/hooks/{key[:-1]}x", content=body).status_code == 401
    assert client.post(f"{API}/hooks/nothing", content=body).status_code == 401
    assert count(services, name) == 1
    challenge = client.get(f"{API}/hooks/{key}", headers={"X-Okta-Verification-Challenge": "abc"})
    assert challenge.json() == {"verification": "abc"}

    client.put(f"{API}/credentials/hook-secret", json={"value": "shared"}, headers=as_admin)
    name, key = _source(client, as_admin, signature_header="X-Hub-Signature-256",
                        signature_secret="hook-secret")  # fmt: skip
    digest = hmac.new(b"shared", body.encode(), "sha256")
    good = (
        f"sha256={digest.hexdigest()}", f"v1=00,v1={digest.hexdigest()}",
        base64.b64encode(digest.digest()).decode(),
    )  # fmt: skip
    for value in good:
        sent = client.post(
            f"{API}/hooks/{key}", content=body, headers={"X-Hub-Signature-256": value}
        )
        assert sent.status_code == 200, value
    for value in ("", "sha256=00", digest.hexdigest()[:-1]):
        sent = client.post(
            f"{API}/hooks/{key}", content=body, headers={"X-Hub-Signature-256": value}
        )
        assert sent.status_code == 401
    assert count(services, name) == 3
    problems = client.get(f"{API}/integrations/problems?subject={name}", headers=as_admin).json()
    assert (problems[0]["kind"], problems[0]["repeated"]) == ("auth", 3)


def test_event_collector_protocol(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    name, key = _source(client, as_admin)
    login = {"Authorization": f"Splunk {key}"}
    line = "<38>Dec 25 10:15:00 web1 sshd[1]: Failed password for bob from 203.0.113.7 port 1 ssh2"
    events = (
        json.dumps({"event": line, "host": "ignored", "time": time.time()})
        + json.dumps(
            {"event": {"user": "eve", "action": "logon"}, "host": "app7", "fields": {"zone": "dmz"}}
        )
        + "\n"
        + json.dumps({"event": "plain text", "host": "app8", "sourcetype": "x"})
    )
    sent = client.post("/services/collector/event", content=events, headers=login)
    assert sent.json() == {"text": "Success", "code": 0}
    assert (
        client.post("/services/collector/raw", content="one\ntwo", headers=login).status_code == 200
    )
    rows = services.db.query(
        f"SELECT source_type, host, user, fields['zone'] FROM {services.db.analytics}.security_events "
        "WHERE source_name = {n:String} AND host != '' ORDER BY host", {"n": name},
    ).rows  # fmt: skip
    assert ("json", "app7", "eve", "dmz") in rows
    assert ("linux", "web1", "bob", "") in rows
    assert "app8" in {r[1] for r in rows}
    assert count(services, name) == 5
    bad = client.post("/services/collector", content='{"event": ""}', headers=login)
    assert (bad.status_code, bad.json()["text"]) == (400, "Event field is required")
    assert client.post("/services/collector", content="{", headers=login).status_code == 400
    wrong = client.post(
        "/services/collector", content=events, headers={"Authorization": "Splunk x"}
    )
    assert (wrong.status_code, wrong.json()["code"]) == (403, 4)
    assert client.get("/services/collector/health").status_code == 200


def test_the_key_of_a_webhook_is_not_logged(
    client: TestClient, as_admin: Headers, caplog: pytest.LogCaptureFixture
) -> None:
    _, key = _source(client, as_admin)
    with caplog.at_level("INFO", logger="app"):
        client.post(f"{API}/hooks/{key}", content="x")
    paths = [getattr(r, "path", "") for r in caplog.records]
    assert key not in " ".join(paths)
