"""The security side from end to end: collect, parse, search, detect, enrich and summarize."""

import asyncio
import gzip
import json
import socket
import ssl
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from clickhouse_connect.driver.client import Client
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.api.deps import Services
from app.core.clickhouse import Database
from app.core.config import CollectorSettings, IntelSettings, Settings
from app.core.errors import AppError, UpstreamError
from app.siem.collector import Collector
from app.siem.delivery import DeliveryService
from app.siem.detector import Worker, enrich
from app.siem.engine import Engine
from app.siem.intel import IntelResult, IntelService, OpenCTIProvider
from app.siem.summary import AlertSummarizer
from tests.integration.conftest import ACCOUNTS

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(scope="module")
def services(client: TestClient) -> Services:
    result: Services = client.app.state.services  # type: ignore[attr-defined]
    return result


def last_days(days: float = 1) -> dict[str, str]:
    now = datetime.now(UTC)
    return {"start": (now - timedelta(days=days)).isoformat(),
            "end": (now + timedelta(minutes=5)).isoformat()}  # fmt: skip


def search(client: TestClient, headers: Headers, query: str, **more: Any) -> dict[str, Any]:
    body = {"range": last_days(), "query": query, **more}
    response = client.post(f"{API}/logs/search", json=body, headers=headers)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


# --- collector -------------------------------------------------------------------------------


class RunningCollector:
    """A collector in its own thread, on ports that the system picks."""

    def __init__(self, settings: CollectorSettings, db: Database | None = None) -> None:
        self.settings, self.db = settings, db
        self.ready = threading.Event()
        self.thread = threading.Thread(target=lambda: asyncio.run(self._main()), daemon=True)

    async def _main(self) -> None:
        self.collector = Collector(self.settings, self.db)
        self.loop = asyncio.get_running_loop()
        task = asyncio.create_task(self.collector.run())
        while not self.collector.tcp_port or (
            self.settings.syslog_tls_cert and not self.collector.tls_port
        ):
            await asyncio.sleep(0.01)
        self.ready.set()
        await task

    def __enter__(self) -> Collector:
        self.thread.start()
        assert self.ready.wait(10)
        return self.collector

    def __exit__(self, *_: object) -> None:
        self.loop.call_soon_threadsafe(self.collector.stop)
        self.thread.join(20)
        assert not self.thread.is_alive()


def collector_settings(tmp_path: Path, **values: Any) -> CollectorSettings:
    return CollectorSettings(
        **{"syslog_host": "127.0.0.1", "syslog_port": 0, "syslog_tls_port": 0, "flow_port": 0, "sflow_port": 0, "snmp_port": 0,
           "spool_dir": tmp_path / "spool", "collector_flush_seconds": 0.2, "log_level": "WARNING",
           **ACCOUNTS, **values}
    )  # fmt: skip


def wait_for(check: Any, seconds: float = 15) -> Any:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.1)
    raise AssertionError("This did not happen in time")


def test_collector_receives_udp_tcp_and_tls(
    client: TestClient, as_admin: Headers, tmp_path: Path
) -> None:
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(  # noqa: S603
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",  # noqa: S607
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )  # fmt: skip
    created = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Loopback devices", "transport": "syslog", "parser": "auto",
        "senders": ["127.0.0.1"], "retention_days": 30,
    })  # fmt: skip
    assert created.status_code == 201
    assert created.json()["key"] == "", "syslog sources have no key"
    now = datetime.now(UTC)
    line = f"<38>1 {now.isoformat()} {{host}} sshd 1 - - Failed password for bob from 203.0.113.7 port 5 ssh2"
    settings = collector_settings(tmp_path, syslog_tls_cert=str(cert), syslog_tls_key=str(key))
    with RunningCollector(settings) as collector:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(line.format(host="via-udp").encode(), ("127.0.0.1", collector.udp_port))
        with socket.create_connection(("127.0.0.1", collector.tcp_port)) as tcp:
            text = line.format(host="via-tcp")
            tcp.sendall(f"{len(text)} {text}".encode())
        context = ssl.create_default_context(cafile=str(cert))
        with (
            socket.create_connection(("127.0.0.1", collector.tls_port)) as plain,
            context.wrap_socket(plain, server_hostname="localhost") as tls,
        ):
            tls.sendall(line.format(host="via-tls").encode() + b"\n")
        page = wait_for(
            lambda: len((p := search(client, as_admin, "host:via-*"))["rows"]) == 3 and p
        )
    assert {r["host"] for r in page["rows"]} == {"via-udp", "via-tcp", "via-tls"}
    assert {r["source_name"] for r in page["rows"]} == {"Loopback devices"}
    assert {(r["action"], r["outcome"], r["user"]) for r in page["rows"]} == {
        ("logon", "failure", "bob")
    }
    listed = client.get(f"{API}/sources", headers=as_admin).json()
    source = next(s for s in listed if s["name"] == "Loopback devices")
    assert (source["state"], source["events_24h"]) == ("active", 3)
    states = client.get(f"{API}/soc/services", headers=as_admin).json()
    assert any(s["service"] == "collector" and s["is_healthy"] for s in states)


def test_no_events_are_lost_while_the_database_is_down(
    client: TestClient, as_admin: Headers, tmp_path: Path
) -> None:
    class Flaky(Database):
        is_down = True

        def insert(self, *args: Any, **kwargs: Any) -> None:
            if self.is_down:
                raise UpstreamError("down")
            super().insert(*args, **kwargs)

    settings = collector_settings(tmp_path, collector_batch_rows=100)
    db = Flaky(settings)
    now = datetime.now(UTC).isoformat()
    lines = [f"<14>1 {now} outage-host app 1 - - message {i}\n" for i in range(250)]
    with RunningCollector(settings, db) as collector:
        with socket.create_connection(("127.0.0.1", collector.tcp_port)) as tcp:
            tcp.sendall("".join(lines).encode())
        wait_for(lambda: collector.spool.files() and not collector.buffer)
    # The collector stopped with a full spool. A new one sends it after the database is back.
    assert Collector(settings, db).spool.files()
    db = Flaky(settings)
    db.is_down = False
    with RunningCollector(settings, db) as collector:
        wait_for(lambda: not collector.spool.files())
    assert search(client, as_admin, "host:outage-host")["total"] == 250


def test_repeated_batch_is_stored_once(services: Services, tmp_path: Path) -> None:
    """When an answer gets lost, the collector sends the same batch again."""
    from app.siem.pipeline import Incoming

    collector = Collector(collector_settings(tmp_path))
    batch_id, items = uuid4(), [Incoming("<14>1 - dedup-host app 1 - - x", datetime.now(UTC))]
    collector.store(batch_id, items)
    collector.store(batch_id, items)
    for table in ("security_events", "source_activity"):
        column = "count()" if table == "security_events" else "sum(events)"
        clause = (
            "host = 'dedup-host'" if table == "security_events" else "source_name = 'Unassigned'"
        )
        rows = services.db.query(f"SELECT {column} FROM it_analytics.{table} WHERE {clause}").rows
        assert rows[0][0] == 1


def test_ingest_account_can_only_add(services: Services) -> None:
    for sql in ("SELECT * FROM it_analytics.security_events", "SELECT * FROM it_app.users",
                "SELECT * FROM it_app.alerts"):  # fmt: skip
        with pytest.raises(AppError):
            services.db.query(sql, account="ingest")


# --- intake over HTTP ------------------------------------------------------------------------


@pytest.fixture(scope="module")
def http_source(client: TestClient, as_admin: Headers, services: Services) -> dict[str, Any]:
    response = client.post(f"{API}/sources", headers=as_admin,
                           json={"name": "CRM", "transport": "http", "parser": "auto"})  # fmt: skip
    assert response.status_code == 201, response.text
    services.pipeline.refresh(force=True)
    result: dict[str, Any] = response.json()
    return result


def test_http_intake(client: TestClient, as_admin: Headers, http_source: dict[str, Any]) -> None:
    key = http_source["key"]
    assert key.startswith("ori_default.")
    assert key not in json.dumps(client.get(f"{API}/sources", headers=as_admin).json())
    now = datetime.now(UTC).isoformat()
    records = [{"timestamp": now, "message": "login failed", "event": "logon", "outcome": "failure",
                "user": f"intake{i}", "src_ip": "203.0.113.8"} for i in range(3)]  # fmt: skip
    body = gzip.compress("\n".join(json.dumps(r) for r in records).encode())
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Encoding": "gzip",
        "Idempotency-Key": "k1",
    }
    for _ in range(2):
        response = client.post(f"{API}/logs", content=body, headers=headers)
        assert response.json() == {"received": 3, "parsed": 3, "partial": 0, "unparsed": 0}
    page = search(client, as_admin, "source_name:CRM user:intake*")
    assert page["total"] == 3, "the repeated request is stored once"
    plain = client.post(f"{API}/logs", content="just a line", headers={"X-OriSOC-Key": key})
    assert plain.json()["received"] == 1


def test_http_intake_refuses(client: TestClient, http_source: dict[str, Any]) -> None:
    good = {"Authorization": f"Bearer {http_source['key']}"}
    for headers in (
        {},
        {"Authorization": "Bearer ori_default." + "0" * 40},
        {"X-OriSOC-Key": "x"},
    ):
        assert client.post(f"{API}/logs", content=b"x", headers=headers).status_code == 401
    assert client.post(f"{API}/logs", content=b"", headers=good).status_code == 400
    assert client.post(f"{API}/logs", content=b"x" * 300_000, headers=good).status_code == 413
    bomb = gzip.compress(b"0" * 50_000_000)
    assert len(bomb) < 200_000
    zipped = {**good, "Content-Encoding": "gzip"}
    assert client.post(f"{API}/logs", content=bomb, headers=zipped).status_code == 413
    assert client.post(f"{API}/logs", content=b"not gzip", headers=zipped).status_code == 400
    other = {**good, "Content-Encoding": "br"}
    assert client.post(f"{API}/logs", content=b"x", headers=other).status_code == 400


def test_a_rotated_or_disabled_key_stops_working(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    data = {"name": "Short-lived", "transport": "http", "parser": "auto"}
    created = client.post(f"{API}/sources", headers=as_admin, json=data).json()
    url = f"{API}/sources/{created['source']['id']}"

    def send(key: str) -> int:
        services.pipeline.refresh(force=True)
        return client.post(f"{API}/logs", content=b"x", headers={"X-OriSOC-Key": key}).status_code

    assert send(created["key"]) == 200
    new_key = client.post(f"{url}/key", headers=as_admin).json()["key"]
    assert [send(created["key"]), send(new_key)] == [401, 200]
    off = client.put(url, headers=as_admin, json={**data, "is_enabled": False})
    assert off.status_code == 200
    assert send(new_key) == 401
    assert client.delete(url, headers=as_admin).status_code == 204
    assert client.get(f"{API}/sources", headers=as_admin).text.count("Short-lived") == 0


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"senders": ["10.0.0.0/99"], "transport": "syslog"}, "senders"),
        ({"timezone": "Mars/Olympus"}, "timezone"),
        ({"parser": "nonsense"}, "parser"),
        ({"retention_days": 0}, "retention_days"),
        ({"name": "CRM"}, "name"),
    ],
)
def test_source_mistakes(
    client: TestClient,
    as_admin: Headers,
    http_source: dict[str, Any],
    change: dict[str, Any],
    message: str,
) -> None:
    data = {"name": "New", "transport": "http", "parser": "auto", **change}
    response = client.post(f"{API}/sources", headers=as_admin, json=data)
    assert response.status_code in (400, 409, 422)
    assert message in response.text


# --- the demo intrusion, from raw lines to alerts --------------------------------------------


@pytest.fixture(scope="module")
def demo(client: TestClient, as_admin: Headers, services: Services) -> Engine:
    report = client.post(f"{API}/datasets/soc-demo/load", headers=as_admin)
    assert report.status_code in (200, 201), report.text
    assert report.json()["rejected"] == 0
    engine = Engine(services.db, services.settings)
    assert len(engine.run_all()) >= 15
    return engine


def alerts(client: TestClient, headers: Headers, **params: Any) -> list[dict[str, Any]]:
    response = client.get(f"{API}/alerts", headers=headers, params={"page_size": 200, **params})
    assert response.status_code == 200, response.text
    result: list[dict[str, Any]] = response.json()["alerts"]
    return result


def test_demo_lines_are_all_parsed(client: TestClient, as_admin: Headers, demo: Engine) -> None:
    body = {"range": last_days(4), "query": "parse_status:failed,partial source_name:!=CRM"}
    body["query"] = (
        'parse_status:failed,partial source_name:"HQ firewall","Windows domain","Linux servers"'
    )
    assert client.post(f"{API}/logs/search", json=body, headers=as_admin).json()["total"] == 0


def test_every_step_of_the_intrusion_raises_an_alert(
    client: TestClient, as_analyst: Headers, demo: Engine
) -> None:
    found = {a["rule_name"] for a in alerts(client, as_analyst)}
    assert {
        "Port scan", "Brute force from one address", "Successful logon after brute force",
        "Privileged command soon after remote logon failures", "New account added to a group",
        "Large upload to the internet", "Traffic to or from a known-bad address", "Password spray",
        "Suspicious PowerShell command line", "Log deleted or logging turned off",
        "Threat reported by a security product", "Web attack patterns", "Sign-in from a new country",
        "Cloud root account used",
    } <= found  # fmt: skip


def test_the_account_that_got_in_is_the_main_user(
    client: TestClient, as_analyst: Headers, demo: Engine
) -> None:
    alert = next(a for a in alerts(client, as_analyst) if a["title"].endswith("force: 203.0.113.45")
                 and a["severity"] == "critical")  # fmt: skip
    assert (alert["user"], alert["host"]) == ("deploy", "web01")
    assert {"root", "admin"} <= set(alert["entities"]["user"])


def test_evidence_links_find_the_same_events(
    client: TestClient, as_analyst: Headers, demo: Engine
) -> None:
    for alert in alerts(client, as_analyst):
        for evidence in alert["evidence"]:
            end = datetime.fromisoformat(evidence["end"]) + timedelta(milliseconds=1)
            body = {"range": {"start": evidence["start"], "end": end.isoformat()},
                    "query": evidence["query"]}  # fmt: skip
            page = client.post(f"{API}/logs/search", json=body, headers=as_analyst).json()
            assert page["total"] == evidence["count"] > 0, alert["title"]


def test_a_second_run_adds_nothing(client: TestClient, as_analyst: Headers, demo: Engine) -> None:
    before = {a["id"]: a["event_count"] for a in alerts(client, as_analyst)}
    assert demo.run_all() == []
    assert {a["id"]: a["event_count"] for a in alerts(client, as_analyst)} == before


def failed_logons(
    client: TestClient, key: str, address: str, count: int, hours_ago: float = 0
) -> None:
    now = datetime.now(UTC) - timedelta(hours=hours_ago)
    lines = [
        json.dumps({"timestamp": (now - timedelta(seconds=i)).isoformat(), "event": "logon",
                    "outcome": "failure", "user": "victim", "src_ip": address, "message": "no"})
        for i in range(count)
    ]  # fmt: skip
    response = client.post(f"{API}/logs", content="\n".join(lines), headers={"X-OriSOC-Key": key})
    assert response.json()["received"] == count


def test_logs_that_arrive_hours_late_still_raise_alerts(
    client: TestClient, as_analyst: Headers, demo: Engine, http_source: dict[str, Any]
) -> None:
    """After an outage, a collector sends old logs. The rules have passed that time already."""
    demo.run_all()
    failed_logons(client, http_source["key"], "203.0.113.160", 12, hours_ago=7)
    titles = [a.title for a in demo.run_all()]
    assert "Brute force from one address: 203.0.113.160" in titles
    assert demo.run_all() == []


def test_open_alerts_grow_and_closed_ones_stay_closed(
    client: TestClient, as_analyst: Headers, demo: Engine, http_source: dict[str, Any],
    admin: Client,
) -> None:  # fmt: skip
    def mine() -> list[dict[str, Any]]:
        return [a for a in alerts(client, as_analyst, search="203.0.113.150")
                if a["rule_name"] == "Brute force from one address"]  # fmt: skip

    failed_logons(client, http_source["key"], "203.0.113.150", 12)
    demo.run_all()
    [alert] = mine()
    assert alert["event_count"] == 12
    failed_logons(client, http_source["key"], "203.0.113.150", 12)
    demo.run_all()
    [grown] = mine()
    assert (grown["id"], grown["event_count"]) == (alert["id"], 24)

    closed = client.patch(f"{API}/alerts/{alert['id']}", headers=as_analyst,
                          json={"status": "false_positive", "note": "Load test"})  # fmt: skip
    assert closed.status_code == 200
    assert closed.json()["closed_at"]
    demo.run_all()
    assert [a["status"] for a in mine()] == ["false_positive"], "old events do not reopen it"
    time.sleep(0.05)
    failed_logons(client, http_source["key"], "203.0.113.150", 1)
    demo.run_all()
    statuses = sorted(a["status"] for a in mine())
    assert statuses == ["false_positive", "new"], "but new activity does get attention"


def test_working_on_an_alert(
    client: TestClient, as_analyst: Headers, as_viewer: Headers, demo: Engine
) -> None:
    alert = next(a for a in alerts(client, as_analyst) if a["rule_name"] == "Port scan")
    url = f"{API}/alerts/{alert['id']}"
    people = client.get(f"{API}/alerts/people", headers=as_analyst).json()
    assert {p["email"] for p in people} >= {"admin@example.com", "analyst@example.com"}
    changed = client.patch(url, headers=as_analyst, json={
        "status": "investigating", "assignee": "analyst@example.com", "note": "Known scanner?"})  # fmt: skip
    assert changed.json()["acknowledged_at"]
    detail = client.get(url, headers=as_analyst).json()
    kinds = [a["kind"] for a in detail["activity"]]
    assert kinds[0] == "created"
    assert {"status", "note"} <= set(kinds)
    assert {a["title"] for a in detail["related"]} > {"Brute force from one address: 203.0.113.45"}
    assert (
        client.patch(url, headers=as_analyst, json={"assignee": "nobody@example.com"}).status_code
        == 400
    )
    assert client.patch(url, headers=as_viewer, json={"status": "resolved"}).status_code == 403
    assert client.patch(url, headers=as_analyst, json={"status": "gone"}).status_code == 422
    assert client.get(f"{API}/alerts/{uuid4()}", headers=as_analyst).status_code == 404


def test_summary_shows_its_queries_and_results(
    client: TestClient, as_analyst: Headers, demo: Engine, admin: Client
) -> None:
    alert = next(a for a in alerts(client, as_analyst) if a["title"].endswith("force: 203.0.113.45")
                 and a["severity"] == "critical")  # fmt: skip
    response = client.post(f"{API}/alerts/{alert['id']}/summary", headers=as_analyst)
    assert response.status_code == 200, response.text
    summary = response.json()
    assert summary["written_by"] == "local"
    assert "68 failed logons (linux), then 1 successful logon (linux)" in summary["text"]
    assert "source 203.0.113.45" in summary["text"]
    assert len(summary["findings"]) == 3
    for finding in summary["findings"]:
        shown = admin.query(finding["sql"].replace("AS e", "AS e", 1))
        assert list(shown.column_names) == finding["columns"]
        assert len(shown.result_rows) == len(finding["rows"]), "the shown SQL gives the shown rows"


class FakeModel:
    name, model, is_external = "openai_compatible", "test-model", True

    def __init__(self) -> None:
        self.sent = ""

    def explain(self, system: str, content: str) -> str:
        self.sent = content
        return "user_1 was used from 203.0.113.45 against host_1."


def test_a_model_gets_no_internal_names(services: Services, demo: Engine) -> None:
    alert = next(a for a in services.alerts.page(page=1, page_size=200).alerts
                 if a.rule_name == "Password spray")  # fmt: skip
    model: Any = FakeModel()
    off = AlertSummarizer(services.db, services.alerts, model, services.settings)
    summary = off.summarize(alert, "tests")
    assert (summary.written_by, model.sent) == ("local", ""), "sharing is off by default"
    settings = services.settings.model_copy(update={"ai_share_alert_context": True})
    on = AlertSummarizer(services.db, services.alerts, model, settings)
    summary = on.summarize(alert, "tests")
    assert (summary.written_by, summary.model) == ("model", "test-model")
    for secret in [*alert.entities["user"], *alert.entities["host"], "10.0.1.10", "corp.example"]:
        assert secret not in model.sent
    assert "user_1" in model.sent
    assert "user_1" not in summary.text, "real names are back in the answer"


# --- rules -----------------------------------------------------------------------------------


RULE = {
    "name": "Many blocked connections", "description": "Test", "severity": "low",
    "logic": {"type": "threshold", "query": "action:connection_denied", "group_by": ["src_ip"],
              "threshold": 20, "window_minutes": 10},
}  # fmt: skip


def test_rule_life_cycle(
    client: TestClient, as_admin: Headers, as_analyst: Headers, demo: Engine
) -> None:
    tried = client.post(f"{API}/detections/test", headers=as_analyst, json=RULE).json()
    assert [t["group"] for t in tried] == ["203.0.113.45"]
    assert tried[0]["events"] >= 20
    assert client.post(f"{API}/detections", headers=as_analyst, json=RULE).status_code == 403
    created = client.post(f"{API}/detections", headers=as_admin, json=RULE)
    assert created.status_code == 201, created.text
    assert client.post(f"{API}/detections", headers=as_admin, json=RULE).status_code == 409
    url = f"{API}/detections/{created.json()['id']}"
    assert [a.title for a in demo.run_all()] == ["Many blocked connections: 203.0.113.45"]
    changed = client.put(url, headers=as_admin, json={**RULE, "is_enabled": False})
    assert changed.json()["is_enabled"] is False
    assert client.delete(url, headers=as_admin).status_code == 204
    assert RULE["name"] not in client.get(f"{API}/detections", headers=as_admin).text


def test_changes_to_builtin_rules_survive_a_restart(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    rule = next(r for r in client.get(f"{API}/detections", headers=as_admin).json()
                if r["name"] == "Port scan")  # fmt: skip
    fields = ("name", "description", "severity", "mitre", "response", "logic", "suppress_minutes")
    data = {k: rule[k] for k in fields} | {"is_enabled": False}
    assert (
        client.put(f"{API}/detections/{rule['id']}", headers=as_admin, json=data).status_code == 200
    )
    services.rules.ensure_builtin()
    assert services.rules.get(UUID(rule["id"])).is_enabled is False
    assert client.delete(f"{API}/detections/{rule['id']}", headers=as_admin).status_code == 204
    assert services.rules.ensure_builtin() == 0, "a deleted rule does not come back"


def test_a_source_that_stops_raises_one_alert(
    services: Services, client: TestClient, as_admin: Headers
) -> None:
    source = next(
        s for s in client.get(f"{API}/sources", headers=as_admin).json() if s["name"] == "CRM"
    )
    data = {k: source[k] for k in ("name", "transport", "parser")} | {"silent_minutes": 30}
    assert (
        client.put(f"{API}/sources/{source['id']}", headers=as_admin, json=data).status_code == 200
    )
    engine = Engine(services.db, services.settings)
    assert engine.check_silent_sources() == []
    later = datetime.now(UTC) + timedelta(hours=1)
    assert [a.title for a in engine.check_silent_sources(later)] == ["No logs from CRM"]
    assert engine.check_silent_sources(later) == []


def test_detector_notifies(settings: Settings, services: Services) -> None:
    sent: list[Any] = []

    def receive(request: httpx.Request) -> httpx.Response:
        sent.append((str(request.url), json.loads(request.content)))
        return httpx.Response(200)

    config = settings.model_copy(update={
        "alert_webhook_url": SecretStr("https://chat.example/hook"), "alert_webhook_min_severity": "high",
        "public_url": "https://siem.example"})  # fmt: skip
    delivery = DeliveryService(services.pg, config, httpx.MockTransport(receive))
    page = services.alerts.page(page=1, page_size=200).alerts
    high = next(a for a in page if a.severity == "critical")
    low = next(a for a in page if a.severity == "medium")
    delivery.alerts([high, low])
    assert delivery.send_due() == 1
    assert delivery.send_due() == 0, "once is enough"
    assert len(sent) == 1
    assert f"https://siem.example/alerts/{high.id}" in json.dumps(sent[0][1])
    worker = Worker(settings, services.db, services.pg)
    # The alerts of the demo tell a story, and that is the only thing that was not known yet.
    assert [a.rule_name for a in worker.tick()] == ["Attack chain"]
    assert worker.tick() == []


# --- threat intelligence ---------------------------------------------------------------------


class CountingProvider:
    name, title = "virustotal", "VirusTotal"

    def __init__(self) -> None:
        self.asked: list[str] = []

    def lookup(self, kind: Any, value: str) -> IntelResult:
        self.asked.append(value)
        return IntelResult(provider=self.name, type=kind, value=value, verdict="malicious", score=90,
                           summary="Bad", looked_up=datetime.now(UTC))  # fmt: skip


def test_lookups_are_cached_and_internal_values_stay_inside(services: Services) -> None:
    provider = CountingProvider()
    intel = IntelService(services.db, services.settings, [provider])
    first, _ = intel.lookup("203.0.113.200")
    again, _ = intel.lookup("203.0.113.200")
    assert (first[0].cached, again[0].cached, provider.asked) == (False, True, ["203.0.113.200"])
    intel.lookup("203.0.113.200", refresh=True)
    assert len(provider.asked) == 2
    for value in (
        "10.0.0.5",
        "192.168.1.1",
        "dc01.corp.example",
        "http://10.0.0.5/admin",
        "fe80::1",
    ):
        results, errors = intel.lookup(value)
        assert results == []
        assert "internal value" in errors[0]
    assert len(provider.asked) == 2


def test_enrichment_is_part_of_the_alert_history(services: Services, demo: Engine) -> None:
    provider = CountingProvider()
    intel = IntelService(services.db, services.settings, [provider])
    alert = next(a for a in services.alerts.page(page=1, page_size=200).alerts
                 if a.rule_name == "Traffic to or from a known-bad address")  # fmt: skip
    assert enrich(alert, intel, services.alerts, "tests") >= 2
    assert provider.asked == ["198.51.100.23"], "10.0.1.10 is internal"
    entry = services.alerts.detail(alert.id).activity[-1]
    assert entry.kind == "enrichment"
    assert "198.51.100.23 is malicious" in entry.text


def test_indicators_mark_new_events(
    client: TestClient, as_admin: Headers, services: Services, http_source: dict[str, Any]
) -> None:
    file = "value,score,description\n203.0.113.222,75,Test list\nnot valid,1,x\n"
    done = client.post(f"{API}/intel/indicators/import", headers=as_admin, data={"source": "CSV"},
                       files={"file": ("list.csv", file, "text/csv")})  # fmt: skip
    assert done.json()["added"] == 1
    assert len(done.json()["rejected"]) == 1
    listed = client.get(
        f"{API}/intel/indicators", headers=as_admin, params={"search": "203.0.113.222"}
    )
    assert listed.json()["indicators"][0]["score"] == 75
    services.pipeline.refresh(force=True)
    failed_logons(client, http_source["key"], "203.0.113.222", 1)
    [row] = search(client, as_admin, "src_ip:203.0.113.222")["rows"]
    assert row["threat_indicator"] == "203.0.113.222"
    removed = client.delete(f"{API}/intel/indicators", headers=as_admin,
                            params={"value": "203.0.113.222", "source": "CSV"})  # fmt: skip
    assert removed.json() == {"removed": 1}


def test_opencti_sync(settings: Settings, services: Services) -> None:
    pages = [[("198.51.100.201", False)], [("198.51.100.201", True)]]
    asked: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(json.loads(request.content)["variables"]["filters"]["filters"])
        nodes = [{"id": "x", "name": "C2", "pattern": f"[ipv4-addr:value = '{v}']", "revoked": r,
                  "x_opencti_score": 90, "valid_until": None, "objectLabel": []}
                 for v, r in pages.pop(0)]  # fmt: skip
        return httpx.Response(200, json={"data": {"indicators": {
            "pageInfo": {"hasNextPage": False, "endCursor": None},
            "edges": [{"node": n} for n in nodes]}}})  # fmt: skip

    config = IntelSettings(
        opencti_url="https://cti.example", opencti_token=SecretStr("t"), **ACCOUNTS
    )
    intel = IntelService(
        services.db, config, [OpenCTIProvider(config, httpx.MockTransport(handler))]
    )

    def listed() -> int:
        return intel.page(page=1, page_size=10, search="198.51.100.201", source="").total

    assert intel.sync_opencti() == 1
    assert listed() == 1
    assert intel.sync_opencti() == 1
    assert listed() == 0, "revoked in OpenCTI, so removed here"
    assert ["x_opencti_score"] in [f["key"] for f in asked[0]]
    assert ["modified"] in [f["key"] for f in asked[1]]
    synced = intel.last_sync()
    assert synced
    assert synced[1]["indicators"] == 1


# --- search, overview, report, assistant -----------------------------------------------------


@pytest.mark.parametrize(
    ("query", "count"),
    [
        ("src_ip:203.0.113.45 action:logon outcome:failure", 68),
        ("src_ip:203.0.113.0/24 host:web01 user:deploy outcome:success", 1),
        ('"198.51.100.23" action:connection_allowed', 26),
        ("event_code:1102", 1),
        ("action:account_created -source_type:windows", 1),
        ("severity:>=critical nothingmatchesthis", 0),
        ("command_line:*-enc*", 1),
    ],
)
def test_search(
    client: TestClient, as_analyst: Headers, demo: Engine, query: str, count: int
) -> None:
    page = search(client, as_analyst, query)
    assert page["total"] == count == sum(page["histogram"]["counts"])


def test_event_details_values_and_export(
    client: TestClient, as_analyst: Headers, demo: Engine
) -> None:
    [row] = search(client, as_analyst, "event_code:1102")["rows"]
    event = client.get(f"{API}/logs/{row['event_id']}", headers=as_analyst,
                       params={"timestamp": row["timestamp"]}).json()  # fmt: skip
    assert event["action"] == "log_cleared"
    assert json.loads(event["raw"])["EventID"] == 1102
    assert client.get(f"{API}/logs/{uuid4()}", headers=as_analyst).status_code == 404
    body = {"range": last_days(), "query": "src_ip:203.0.113.45 action:logon outcome:failure"}
    top = client.post(f"{API}/logs/values", headers=as_analyst, params={"field": "user"}, json=body)
    assert top.json()["total"] == 68
    assert top.json()["values"][0][1] >= top.json()["values"][-1][1]
    bad = client.post(f"{API}/logs/values", headers=as_analyst, params={"field": "raw"}, json=body)
    assert bad.status_code == 400
    export = client.post(f"{API}/logs/export", headers=as_analyst, json=body)
    assert len(export.text.strip().splitlines()) == 69
    wrong = client.post(f"{API}/logs/search", headers=as_analyst, json={**body, "query": "nope:1"})
    assert wrong.status_code == 400
    assert "no field named nope" in wrong.text


def test_overview_and_report(
    client: TestClient, as_analyst: Headers, as_viewer: Headers, demo: Engine
) -> None:
    full = client.get(f"{API}/soc/overview", headers=as_analyst, params=last_days()).json()
    assert full["figures"]["events"]["value"] > 1000
    assert full["failed_logon_sources"][0] == {"name": "203.0.113.45", "count": 68}
    assert sum(full["open_alerts"].values()) >= 15
    assert len(full["activity"]["buckets"]) == len(full["activity"]["series"]["network"])
    limited = client.get(f"{API}/soc/overview", headers=as_viewer, params=last_days())
    assert limited.status_code == 200
    assert "203.0.113.45" not in limited.text, "viewers see totals only"
    report = client.get(f"{API}/soc/report", headers=as_analyst, params=last_days()).json()
    assert report["alerts_by_status"]["false_positive"] == 1
    assert report["false_positive_percent"] == 100
    assert report["minutes_to_close"] is not None
    text = client.get(f"{API}/soc/report", headers=as_analyst,
                      params={**last_days(), "format": "csv"}).text  # fmt: skip
    assert "alerts by rule,Port scan,1" in text


@pytest.mark.parametrize(
    ("method", "path", "viewer", "analyst"),
    [
        ("GET", "/soc/overview", 200, 200), ("GET", "/alerts", 403, 200),
        ("GET", "/detections", 403, 200), ("GET", "/intel/indicators", 403, 200),
        ("GET", "/sources", 403, 200), ("GET", "/parsers", 403, 200), ("GET", "/logs/fields", 403, 200),
        ("POST", "/sources", 403, 403), ("POST", "/intel/indicators", 403, 403),
        ("POST", "/intel/opencti/sync", 403, 403), ("POST", "/parsers/custom", 403, 403),
    ],
)  # fmt: skip
def test_permissions(
    client: TestClient, as_viewer: Headers, as_analyst: Headers, method: str, path: str,
    viewer: int, analyst: int,
) -> None:  # fmt: skip
    params = last_days() if path.startswith("/soc") else {}
    for headers, expected in ((as_viewer, viewer), (as_analyst, analyst), ({}, 401)):
        client.cookies.clear()
        response = client.request(method, API + path, headers=headers, params=params)
        assert response.status_code == expected, f"{path}: {response.text}"


def test_custom_parser_life_cycle(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    definition = {"format": "regex", "match": "^DOOR ", "pattern": r"^DOOR (?P<user>\w+) (?P<host>\w+)$",
                  "constants": {"category": "authentication", "action": "logon"}}  # fmt: skip
    line = "DOOR bob gate7"
    tried = client.post(
        f"{API}/parsers/test", headers=as_admin, json={"text": line, "definition": definition}
    )
    assert (tried.json()[0]["user"], tried.json()[0]["host"]) == ("bob", "gate7")
    body = {"name": "door", "description": "Door system", "definition": definition}
    assert client.post(f"{API}/parsers/custom", headers=as_admin, json=body).status_code == 201
    assert client.post(f"{API}/parsers/custom", headers=as_admin, json=body).status_code == 409
    taken = {**body, "name": "windows"}
    assert client.post(f"{API}/parsers/custom", headers=as_admin, json=taken).status_code in (
        400,
        409,
    )
    created = client.post(f"{API}/sources", headers=as_admin,
                          json={"name": "Doors", "transport": "http", "parser": "door"}).json()  # fmt: skip
    services.pipeline.refresh(force=True)
    sent = client.post(f"{API}/logs", content=line, headers={"X-OriSOC-Key": created["key"]})
    assert sent.json()["parsed"] == 1
    [row] = search(client, as_admin, "source_type:door")["rows"]
    assert (row["user"], row["host"]) == ("bob", "gate7")
    in_use = client.delete(f"{API}/parsers/custom/door", headers=as_admin)
    assert in_use.status_code == 409
    client.delete(f"{API}/sources/{created['source']['id']}", headers=as_admin)
    assert client.delete(f"{API}/parsers/custom/door", headers=as_admin).status_code == 204


@pytest.mark.parametrize(
    ("question", "status", "first"),
    [
        ("Failed logons by source IP in the last 24 hours", "answered", ["203.0.113.45", 68]),
        ("How many alerts were created today by severity?", "answered", None),
        ("Delete all alerts", "refused", None),
        ("Show me the raw log lines and passwords", "refused", None),
    ],
)
def test_assistant_answers_security_questions(
    client: TestClient, as_analyst: Headers, demo: Engine, question: str, status: str,
    first: list[Any] | None,
) -> None:  # fmt: skip
    answer = client.post(
        f"{API}/assistant/ask", headers=as_analyst, json={"question": question}
    ).json()
    assert answer["status"] == status, answer
    if first:
        assert answer["rows"][0] == first
        assert "security_events" in answer["sql"]


def test_changes_are_in_the_audit_log(client: TestClient, as_admin: Headers) -> None:
    rows = client.get(f"{API}/audit", headers=as_admin, params={"page_size": 200})
    assert rows.status_code == 200, rows.text
    for action in (
        "source.create",
        "source.rotate_key",
        "alert.update",
        "detection.create",
        "intel.import",
    ):
        assert action in rows.text
    assert "ori_" not in rows.text, "keys are never written to the log"


def test_retention_can_be_applied_to_stored_events(
    client: TestClient, as_admin: Headers, admin: Client
) -> None:
    source = next(s for s in client.get(f"{API}/sources", headers=as_admin).json()
                  if s["name"] == "Loopback devices")  # fmt: skip
    data = {"name": source["name"], "transport": "syslog", "parser": "auto",
            "senders": source["senders"], "retention_days": 7}  # fmt: skip
    changed = client.put(f"{API}/sources/{source['id']}", headers=as_admin, json=data,
                         params={"apply_retention_to_existing": True})  # fmt: skip
    assert changed.status_code == 200
    sql = "SELECT groupUniqArray(retention_days) FROM it_analytics.security_events WHERE source_name = 'Loopback devices'"
    wait_for(lambda: admin.query(sql).result_rows[0][0] == [7])
