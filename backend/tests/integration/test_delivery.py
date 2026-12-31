"""Messages by mail and webhook, health of log sources, and the regular test event."""

import json
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.api.deps import Services
from app.siem.alerts import Alert
from app.siem.canary import Canary
from app.siem.delivery import WAITS, DeliveryService
from app.siem.quality import QualityService
from tests.integration.test_siem import RunningCollector, collector_settings, wait_for

API = "/api/v1"
Headers = dict[str, str]


class MailServer(threading.Thread):
    """Enough of SMTP for one client at a time, with STARTTLS and a password."""

    def __init__(self, cert: Path, key: Path) -> None:
        super().__init__(daemon=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.mails: list[str] = []
        self.said: list[str] = []
        self.answer = "250 taken"
        self.start()

    def run(self) -> None:
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            try:
                self._talk(connection)
            except OSError:
                pass
            finally:
                connection.close()

    def _talk(self, connection: socket.socket) -> None:
        stream, is_safe = connection.makefile("rwb"), False

        def say(text: str) -> None:
            stream.write(text.encode() + b"\r\n")
            stream.flush()

        say("220 mail.test")
        while line := stream.readline().decode().strip():
            self.said.append(("tls " if is_safe else "plain ") + line)
            word = line.split()[0].upper()
            if word == "EHLO":
                say("250-mail.test\r\n250-STARTTLS\r\n250 AUTH PLAIN")
            elif word == "STARTTLS":
                say("220 go")
                connection = self.context.wrap_socket(connection, server_side=True)
                stream, is_safe = connection.makefile("rwb"), True
            elif word == "AUTH":
                say("235 welcome")
            elif word == "DATA":
                say("354 go")
                lines = []
                while (text := stream.readline().decode()).strip("\r\n") != ".":
                    lines.append(text)
                if self.answer == "":
                    return
                if self.answer.startswith("250"):
                    self.mails.append("".join(lines))
                say(self.answer)
            elif word == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(  # noqa: S603
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",  # noqa: S607
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True,
    )  # fmt: skip
    return cert, key


@pytest.fixture
def clean(services: Services) -> Iterator[None]:
    yield
    for table in ("notifications", "notification_channels", "notification_silences",
                  "source_problems", "source_quality", "canary_runs"):  # fmt: skip
        services.pg.run(f"DELETE FROM {table}")


def alert(**values: Any) -> Alert:
    now = datetime.now(UTC)
    return Alert(**{
        "id": uuid4(), "rule_id": uuid4(), "rule_name": "Many failed logons", "severity": "high",
        "title": "Many failed logons of olivia.haque", "description": "", "status": "new",
        "first_seen": now, "last_seen": now, "event_count": 7, "user": "olivia.haque",
        "created_at": now, "updated_at": now, **values})  # fmt: skip


def last(services: Services) -> dict[str, Any]:
    row = services.pg.one("SELECT * FROM notifications ORDER BY created_at DESC LIMIT 1")
    assert row
    return dict(row)


def later(services: Services) -> None:
    services.pg.run("UPDATE notifications SET next_try = now() WHERE status = 'queued'")


@pytest.mark.usefixtures("clean")
def test_mail_goes_out_encrypted_and_says_no_names(
    services: Services, certificate: tuple[Path, Path]
) -> None:
    server = MailServer(*certificate)
    settings = services.settings.model_copy(update={
        "smtp_host": "localhost", "smtp_port": server.port, "smtp_user": "orisoc",
        "smtp_password": SecretStr("mail-password"), "smtp_from": "orisoc@siem.example",
        "smtp_ca_file": str(certificate[0]), "smtp_allowed_domains": "siem.example",
        "public_url": "https://siem.example"})  # fmt: skip
    mail = DeliveryService(services.pg, settings)
    from app.core.errors import BadRequestError
    from app.siem.delivery import ChannelInput, RouteInput

    with pytest.raises(BadRequestError, match="outside of the domains"):
        mail.save_channel(ChannelInput(name="x", kind="email", recipients=["a@evil.example"]), "me")
    mail.save_channel(
        ChannelInput(name="Team", kind="email", recipients=["soc@siem.example"]), "me"
    )
    channel = mail.channels()[0]
    assert mail.alerts([alert()]) == 0, "nothing goes anywhere without a route"
    mail.add_route(RouteInput(topic="alert", min_severity="high", channel_id=channel.id), "me")
    low, high = alert(severity="low"), alert(title="Bad\r\nBcc: x@evil.example")
    assert mail.alerts([low, high]) == 1
    assert mail.send_due() == 1
    text = server.mails[0]
    assert "Subject: [high] New alert: Many failed logons" in text
    assert f"https://siem.example/alerts/{high.id}" in text
    assert "olivia" not in text.lower()
    assert "evil" not in text
    assert mail.alerts([high]) == 0, "the same alert is one message"
    # The password and the mail travel only after STARTTLS.
    plain = [s for s in server.said if s.startswith("plain")]
    assert [p.split()[1].upper() for p in plain] == ["EHLO", "STARTTLS"]

    # An unknown certificate, a refusal and a broken connection are told apart.
    stranger = DeliveryService(services.pg, settings.model_copy(update={"smtp_ca_file": ""}))
    assert stranger.test(channel.id, "me").status == "failed"
    server.answer = "550 no such mailbox"
    refused = mail.test(channel.id, "me")
    assert (refused.status, "550" in refused.problem) == ("failed", True)
    server.answer = ""
    assert mail.test(channel.id, "me").status == "unknown"
    bare = DeliveryService(services.pg, settings.model_copy(update={"smtp_security": "none"}))
    assert "never sent without encryption" in bare.test(channel.id, "me").problem
    server.socket.close()


@pytest.fixture
def webhook(client: TestClient, as_admin: Headers, services: Services) -> list[Any]:
    """A channel to a receiver that keeps what comes. Put a number in front to make it refuse."""
    received: list[Any] = []

    def receive(request: httpx.Request) -> httpx.Response:
        if received and isinstance(received[0], int):
            return httpx.Response(received[0])
        received.append({"host": request.url.host, **json.loads(request.content)})
        return httpx.Response(204)

    services.delivery._client = httpx.Client(transport=httpx.MockTransport(receive))
    client.put(f"{API}/credentials/chat", headers=as_admin,
               json={"value": "https://chat.example/hook/very-secret"})  # fmt: skip
    made = client.post(f"{API}/messages/channels", headers=as_admin,
                       json={"name": "Chat", "kind": "webhook", "credential": "chat"})  # fmt: skip
    assert made.status_code == 201, made.text
    for topic in ("alert", "source", "report"):
        body = {"topic": topic, "min_severity": "informational", "channel_id": made.json()[0]["id"]}
        assert client.post(f"{API}/messages/routes", headers=as_admin, json=body).status_code == 201
    return received


@pytest.mark.usefixtures("clean")
def test_a_receiver_that_is_down_delays_and_loses_nothing(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services,
    webhook: list[Any],
) -> None:  # fmt: skip
    delivery = services.delivery
    webhook.append(503)
    delivery.alerts([alert()])
    assert delivery.send_due() == 0
    row = last(services)
    assert (row["status"], row["attempts"], "503" in row["problem"]) == ("queued", 1, True)
    assert delivery.send_due() == 0, "it waits before it tries again"
    assert last(services)["attempts"] == 1
    webhook.clear()
    later(services)
    assert delivery.send_due() == 1
    assert webhook[0]["subject"] == "[high] New alert: Many failed logons"
    assert last(services)["status"] == "accepted"

    # Given up after the last attempt, which everybody can see and repeat.
    webhook.insert(0, 500)
    delivery.alerts([alert()])
    for _ in range(len(WAITS) + 1):
        later(services)
        delivery.send_due()
    row = last(services)
    assert (row["status"], row["attempts"]) == ("failed", len(WAITS) + 1)
    assert delivery.figures()["failed"] == 1
    listed = client.get(f"{API}/messages?status=failed", headers=as_analyst).json()
    assert [m["channel"] for m in listed] == ["Chat"]
    assert "very-secret" not in json.dumps(listed)
    again = f"{API}/messages/{row['id']}/again"
    assert client.post(again, headers=as_analyst).status_code == 403
    assert client.post(again, headers=as_admin).status_code == 202
    webhook.pop(0)
    assert delivery.send_due() == 1

    # A process that died while it was sending leaves the message for the next one.
    delivery.alerts([alert()])
    services.pg.run("UPDATE notifications SET status = 'sending', next_try = now() - INTERVAL "
                    "'1 second' WHERE status = 'queued'")  # fmt: skip
    assert delivery.send_due() == 1


@pytest.mark.usefixtures("clean")
def test_many_alerts_are_one_message_and_maintenance_is_quiet(
    client: TestClient, as_admin: Headers, services: Services, webhook: list[Any]
) -> None:
    delivery = services.delivery
    assert delivery.alerts([alert() for _ in range(9)]) == 1
    delivery.send_due()
    assert webhook[0]["subject"] == "[high] 9 new alerts: Many failed logons"
    now = datetime.now(UTC)
    period = {"topic": "alert", "matching": "failed logons", "reason": "Test of the domain",
              "starts_at": (now - timedelta(minutes=1)).isoformat(),
              "ends_at": (now + timedelta(hours=1)).isoformat()}  # fmt: skip
    made = client.post(f"{API}/messages/silences", headers=as_admin, json=period)
    assert made.status_code == 201, made.text
    delivery.alerts([alert()])
    assert last(services)["status"] == "silenced"
    delivery.alerts([alert(rule_name="Log cleared")])
    assert delivery.send_due() == 1
    ended = f"{API}/messages/silences/{made.json()[0]['id']}"
    assert client.delete(ended, headers=as_admin).status_code == 204
    delivery.alerts([alert()])
    assert delivery.send_due() == 1


@pytest.mark.usefixtures("clean")
def test_owner_and_waiting_time_choose_the_route(
    client: TestClient, as_admin: Headers, services: Services, webhook: list[Any]
) -> None:
    delivery = services.delivery
    channel = delivery.channels()[0].id
    services.pg.run("DELETE FROM notification_routes")
    for more in ({"owner": "olivia@example.com"}, {"after_minutes": 30}):
        body = {"topic": "alert", "min_severity": "medium", "channel_id": str(channel), **more}
        assert client.post(f"{API}/messages/routes", headers=as_admin, json=body).status_code == 201
    old = datetime.now(UTC) - timedelta(minutes=45)
    mine = alert(assignee="olivia@example.com", created_at=old)
    lost, fresh = alert(created_at=old), alert()
    assert delivery.alerts([mine, fresh]) == 1
    assert delivery.escalate([mine, lost, fresh]) == 1
    assert delivery.escalate([mine, lost, fresh]) == 0
    delivery.send_due()
    assert "Nobody took this for 30 minutes" in [w["subject"] for w in webhook][-1]
    bad = {"topic": "report", "after_minutes": 5, "channel_id": str(channel)}
    assert client.post(f"{API}/messages/routes", headers=as_admin, json=bad).status_code == 400


def test_a_webhook_never_goes_to_the_address_of_cloud_credentials(
    client: TestClient, as_admin: Headers
) -> None:
    for url in ("http://169.254.169.254/latest", "file:///etc/passwd", "gopher://x"):
        client.put(f"{API}/credentials/bad", headers=as_admin, json={"value": url})
        body = {"name": "Bad", "kind": "webhook", "credential": "bad"}
        made = client.post(f"{API}/messages/channels", headers=as_admin, json=body)
        assert made.status_code == 400
        assert "169" not in made.text


# --- log sources -----------------------------------------------------------------------------


def send(client: TestClient, key: str, count: int, **values: Any) -> None:
    lines = [{"action": "logon", "category": "authentication", "outcome": "failure",
              "user": "u17", "host": "web01", "src_ip": "203.0.113.8", **values}
             for _ in range(count)]  # fmt: skip
    sent = client.post(f"{API}/logs", headers={"X-OriSOC-Key": key}, json=lines)
    assert sent.status_code in (200, 202), sent.text


@pytest.mark.usefixtures("clean")
def test_a_lost_field_is_told_once_and_so_is_its_return(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services,
    webhook: list[Any],
) -> None:  # fmt: skip
    sources = {}
    for name in ("Portal", "Other"):
        made = client.post(f"{API}/sources", headers=as_admin, json={
            "name": name, "transport": "http", "parser": "json"})  # fmt: skip
        sources[name] = made.json()["key"]
    # A week in which every event had a user.
    today = datetime.now(UTC).date()
    for name in sources:
        for back in range(1, 8):
            services.pg.run(
                "INSERT INTO source_quality (source_name, source_type, day, events, unparsed, "
                "filled) VALUES (%s, 'json', %s, 960, 0, %s)",
                [name, today - timedelta(days=back), json.dumps({"user": 960, "host": 950})])  # fmt: skip
    quality: QualityService = services.quality
    send(client, sources["Portal"], 60, user="")
    send(client, sources["Other"], 60)
    new = quality.check()
    assert [(p.source_name, p.kind, p.subject) for p in new] == [("Portal", "field", "user")]
    rules = new[0].details["rules"]
    assert rules, "rules about accounts depend on it"
    assert quality.check() == []
    services.delivery.send_due()
    assert [w["subject"] for w in webhook] == ["Log source Portal lost the field user"]
    assert "rules depend on it" in webhook[0]["text"]
    seen = client.get(f"{API}/source-problems", headers=as_analyst).json()
    assert seen[0]["text"] == "user is filled in 0% of the events of json, before in 100%."
    metrics = client.get("/metrics").text
    assert "orisoc_source_problems" in metrics

    send(client, sources["Portal"], 600)
    assert quality.check() == []
    assert quality.open() == []
    services.delivery.send_due()
    assert webhook[-1]["subject"] == "Over: Log source Portal lost the field user"
    assert len(webhook) == 2


@pytest.mark.usefixtures("clean")
def test_a_silent_source_is_told_once_and_so_is_its_return(
    client: TestClient, as_admin: Headers, services: Services, webhook: list[Any]
) -> None:
    made = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Quiet one", "transport": "http", "parser": "json", "silent_minutes": 30})  # fmt: skip
    send(client, made.json()["key"], 1)
    quality, hour = services.quality, datetime.now(UTC) + timedelta(hours=1)
    assert quality.check(fields=False) == []
    assert [p.source_name for p in quality.check(hour, fields=False)] == ["Quiet one"]
    assert quality.check(hour, fields=False) == []
    quality.check(fields=False)
    services.delivery.send_due()
    assert [w["subject"] for w in webhook] == [
        "Log source Quiet one is silent", "Over: Log source Quiet one is silent"]  # fmt: skip


# --- the regular test event ------------------------------------------------------------------


@pytest.mark.usefixtures("clean")
def test_the_test_event_goes_the_whole_way_and_a_break_is_seen(
    client: TestClient, as_admin: Headers, services: Services, webhook: list[Any], tmp_path: Path
) -> None:
    before = client.get(f"{API}/alerts", headers=as_admin).json()["total"]
    # The collector refuses unknown senders, and takes the test event all the same.
    settings = collector_settings(tmp_path, collector_accept_unknown=False)
    with RunningCollector(settings) as collector:
        own = services.settings.model_copy(update={
            "canary_minutes": 5, "canary_channel": "Chat",
            "canary_target": f"127.0.0.1:{collector.tcp_port}"})  # fmt: skip
        canary = Canary(services.pg, services.db, own, services.delivery)
        canary.start()

        def arrived() -> bool:
            canary.follow()
            services.delivery.send_due()
            return bool(canary.history()[0].told_at)

        wait_for(arrived)
        run = canary.history()[0]
        assert run.stored_at
        assert run.found_at
        assert [w["subject"] for w in webhook] == ["OriSOC check"]
        assert (canary.age() or 0) < 60
        assert client.get(f"{API}/alerts", headers=as_admin).json()["total"] == before
        # It is no log source that somebody has to look after, and no event of the business.
        assert client.get(f"{API}/sources/unassigned", headers=as_admin).json() == []

        # The way of the messages breaks, while everything before it works.
        webhook.insert(0, 500)
        services.pg.run("UPDATE canary_runs SET sent_at = sent_at - INTERVAL '30 minutes'")
        canary.start()
        wait_for(lambda: canary.follow() or canary.history()[0].found_at)  # type: ignore[func-returns-value]
        services.delivery.send_due()
        canary.follow(datetime.now(UTC) + timedelta(minutes=6))
    assert canary.history()[0].problem == "The message about it was not accepted."
    assert (canary.age() or 0) >= 1800, "the monitoring sees the age grow"

    gone = own.model_copy(update={"canary_target": "127.0.0.1:1"})
    Canary(services.pg, services.db, gone, services.delivery).start()
    assert "cannot be reached" in canary.history()[0].problem
