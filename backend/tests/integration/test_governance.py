"""Service levels across a pause, a handover and a reopened case, controls with their evidence,
packages that can be checked, and alerts about changes of the protection."""

import hashlib
import io
import json
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.engine import Engine
from app.siem.self_watch import watch
from tests.integration.test_delivery import send

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("cases", "controls", "service_levels", "notifications", "source_problems"):
        services.pg.run(f"DELETE FROM {table}")


def back(services: Services, number: str, minutes: int) -> None:
    """Moves a case into the past, with everything that happened to it."""
    names = ("created_at", "acknowledged_at", "triaged_at", "contained_at", "recovered_at",
             "closed_at")  # fmt: skip
    sets = ", ".join(f"{n} = {n} - make_interval(mins => %(m)s)" for n in names)
    services.pg.run(f"UPDATE cases SET {sets} WHERE id = %(id)s", {"m": minutes, "id": number})
    services.pg.run(
        "UPDATE case_pauses SET started_at = started_at - make_interval(mins => %(m)s), "
        "ended_at = ended_at - make_interval(mins => %(m)s) WHERE case_id = %(id)s",
        {"m": minutes, "id": number})  # fmt: skip


def test_the_time_of_a_case(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    levels = {"is_enabled": True, "targets": {"high": {"acknowledge": 15, "contain": 60}}}
    assert client.put(f"{API}/service-levels", headers=as_analyst, json=levels).status_code == 403
    assert client.put(f"{API}/service-levels", headers=as_admin, json=levels).status_code == 200
    made = client.post(f"{API}/cases", headers=as_analyst,
                       json={"title": "Slow one", "severity": "high"}).json()  # fmt: skip
    number, path = made["id"], f"{API}/cases/{made['id']}"
    delivery = services.delivery
    services.pg.run("DELETE FROM notification_channels")
    client.put(f"{API}/credentials/chat", headers=as_admin, json={"value": "https://x.example/h"})
    channel = client.post(f"{API}/messages/channels", headers=as_admin, json={
        "name": "Lead", "kind": "webhook", "credential": "chat"}).json()[0]["id"]  # fmt: skip
    client.post(f"{API}/messages/routes", headers=as_admin, json={
        "topic": "case", "min_severity": "medium", "channel_id": channel})  # fmt: skip

    def timers() -> dict[str, dict[str, Any]]:
        found = client.get(f"{path}/service-levels", headers=as_analyst).json()
        return {t["step"]: t for t in found["timers"]}

    back(services, number, 20)
    assert timers()["acknowledge"]["state"] == "overdue"
    assert services.service_levels.tell_overdue() == 1
    assert services.service_levels.tell_overdue() == 0, "told once"
    message = delivery.history()[0]
    assert message.subject.endswith("is late: not taken")

    # Taken, handed over, and paused for half an hour. Only 40 minutes count.
    client.patch(path, headers=as_analyst, json={"assignee": "analyst@example.com"})
    assert timers()["acknowledge"]["state"] == "late"
    client.patch(path, headers=as_analyst, json={"assignee": "admin@example.com",
                                                 "note": "Handover to the night shift"})  # fmt: skip
    body = {"reason": "Waits for the provider"}
    assert client.post(f"{path}/pause", headers=as_analyst, json=body).status_code == 204
    assert client.post(f"{path}/pause", headers=as_analyst, json=body).status_code == 409
    assert timers()["contain"]["state"] == "paused"
    back(services, number, 30)
    assert client.post(f"{path}/resume", headers=as_analyst).status_code == 204
    back(services, number, 20)
    assert timers()["contain"]["minutes"] == 40
    client.patch(path, headers=as_analyst, json={"status": "contained"})
    assert (timers()["contain"]["state"], timers()["contain"]["minutes"]) == ("done", 40)
    assert client.post(f"{path}/steps/contain", headers=as_analyst).status_code == 409
    assert client.post(f"{path}/steps/recover", headers=as_analyst).status_code == 204

    # Closed for an hour and opened again: that hour does not count either.
    closing = {"status": "closed", "resolution": "true_positive", "closing_note": "Done"}
    client.patch(path, headers=as_analyst, json=closing)
    back(services, number, 60)
    client.patch(path, headers=as_analyst, json={"status": "investigating"})
    assert timers()["close"]["minutes"] == 40
    assert timers()["contain"]["minutes"] == 40, "the first time counts"
    client.patch(path, headers=as_analyst, json={**closing, "resolution": "inconclusive"})

    now = datetime.now(UTC)
    report = client.get(f"{API}/service-levels/report", headers=as_analyst, params={
        "start": (now - timedelta(days=1)).isoformat(), "end": now.isoformat()}).json()  # fmt: skip
    rows = {r["step"]: r for r in report["rows"]}
    assert (rows["contain"]["done"], rows["contain"]["in_time"], rows["contain"]["median"]) == (
        1, 1, 40)  # fmt: skip
    assert (rows["triage"]["missing"], rows["triage"]["median"]) == (1, None)
    assert [r["step"] for r in report["late"]] == ["acknowledge"]


def test_a_control_from_the_mapping_to_the_review(
    client: TestClient, as_admin: Headers, as_viewer: Headers, services: Services
) -> None:
    path = f"{API}/controls"
    added = client.post(f"{path}/templates/PCI DSS", headers=as_admin).json()
    assert added["added"] == 7
    assert client.post(f"{path}/templates/PCI DSS", headers=as_admin).json()["added"] == 0
    control = next(c for c in client.get(path, headers=as_viewer).json() if c["control"] == "8.3.4")
    one = f"{path}/{control['id']}"
    seen = client.get(f"{one}/evidence", headers=as_viewer).json()
    assert seen["state"] == "mapped"
    assert client.post(f"{one}/review", headers=as_admin).status_code == 409

    source = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Payment servers", "transport": "http", "parser": "json",
        "silent_minutes": 30}).json()  # fmt: skip
    rule = client.post(f"{API}/detections", headers=as_admin, json={
        "name": f"Lockout {uuid4().hex[:6]}", "severity": "low", "logic": {"type": "threshold",
        "query": "action:account_locked source_name:\"Payment servers\"", "threshold": 1}}).json()  # fmt: skip
    data = {k: control[k] for k in ("framework", "edition", "control", "title")} | {
        "owner": "olivia@example.com", "evidence": {
            "sources": ["Payment servers"], "rules": [rule["name"]],
            "searches": [{"title": "Lockouts", "query": "action:account_locked"}]}}  # fmt: skip
    assert client.put(one, headers=as_viewer, json=data).status_code == 403
    assert client.put(one, headers=as_admin, json=data).status_code == 200
    seen = client.get(f"{one}/evidence", headers=as_viewer).json()
    assert seen["state"] == "insufficient"
    assert "Payment servers sent nothing in this period." in seen["gaps"]

    send(client, source["key"], 3, action="account_locked")
    Engine(services.db, services.settings).run_all()
    seen = client.get(f"{one}/evidence", headers=as_viewer).json()
    assert (seen["state"], seen["gaps"]) == ("evidence", [])
    assert seen["searches"][0]["events"] >= 3
    assert seen["sources"][0]["events"] == 3
    assert client.post(f"{one}/review", headers=as_viewer).status_code == 403
    assert client.post(f"{one}/review", headers=as_admin).json()["state"] == "reviewed"
    client.put(one, headers=as_admin, json={**data, "exceptions": "One old server"})
    assert client.get(f"{one}/evidence", headers=as_viewer).json()["state"] == "evidence"
    client.put(one, headers=as_admin, json={**data, "in_scope": False})
    assert client.get(f"{one}/evidence", headers=as_viewer).json()["state"] == "out_of_scope"
    bad = {**data, "evidence": {"searches": [{"title": "x", "query": "nofield:1"}]}}
    assert client.put(one, headers=as_admin, json=bad).status_code == 400
    client.delete(f"{API}/detections/{rule['id']}", headers=as_admin)


def test_a_package_can_be_checked_and_redacted(
    client: TestClient, as_admin: Headers, as_analyst: Headers, as_viewer: Headers,
    services: Services,
) -> None:  # fmt: skip
    source = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Exports", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    rule = client.post(f"{API}/detections", headers=as_admin, json={
        "name": f"Export {uuid4().hex[:6]}", "severity": "high", "logic": {"type": "threshold",
        "query": "user:olivia.haque action:api_call", "threshold": 2, "group_by": ["user"]}}).json()  # fmt: skip
    send(client, source, 2, action="api_call", user="olivia.haque", host="fin-db-77",
         src_ip="10.66.1.9", message="=cmd() exported by olivia.haque")  # fmt: skip
    alert = next(a for a in Engine(services.db, services.settings).run_all()
                 if str(a.rule_id) == rule["id"])  # fmt: skip
    client.put(f"{API}/detections/{rule['id']}", headers=as_admin, json={
        "name": rule["name"], "severity": "low", "logic": rule["logic"]})  # fmt: skip
    case = client.post(f"{API}/cases", headers=as_analyst, json={
        "title": "Export by olivia.haque", "alert_ids": [str(alert.id)]}).json()  # fmt: skip
    path = f"{API}/cases/{case['id']}/package"
    assert client.post(path, headers=as_viewer).status_code == 403
    made = client.post(path, headers=as_analyst)
    assert made.status_code == 200, made.text

    def unpack(data: bytes) -> dict[str, bytes]:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            return {n: package.read(n) for n in package.namelist()}

    files = unpack(made.content)
    for line in files["SHA256SUMS"].decode().splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256(files[name]).hexdigest() == digest
    assert len(files["SHA256SUMS"].decode().splitlines()) == len(files) - 1
    events = [json.loads(x) for x in files["events.jsonl"].decode().splitlines()]
    assert len(events) == 2
    assert {e["user"] for e in events} == {"olivia.haque"}
    kept = json.loads(files["alerts.json"])[0]
    assert kept["rule_at_that_time"]["rule"]["severity"] == "high", "not the rule of today"
    assert json.loads(files["custody.json"])[0]["kind"] == "created"
    entry = client.get(f"{API}/audit?action=case.package", headers=as_admin).json()["entries"][0]
    total = hashlib.sha256(files["SHA256SUMS"]).hexdigest()
    assert entry["details"]["summary"]["sums_sha256"] == total

    hidden = b"".join(
        unpack(client.post(f"{path}?redact=true", headers=as_analyst).content).values()
    )
    for name in (b"olivia", b"haque", b"fin-db-77", b"10.66.1.9"):
        assert name not in hidden.lower()
    assert b"REDACTED" in hidden
    client.delete(f"{API}/detections/{rule['id']}", headers=as_admin)


def test_weaker_protection_raises_an_alert_once(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    body = {"name": f"Guard {uuid4().hex[:6]}", "severity": "low", "logic": {
        "type": "threshold", "query": "user:nobody", "threshold": 1}}  # fmt: skip
    rule = client.post(f"{API}/detections", headers=as_admin, json=body).json()
    watch(services.db, services.alerts)
    client.put(
        f"{API}/detections/{rule['id']}", headers=as_admin, json={**body, "severity": "high"}
    )
    assert watch(services.db, services.alerts) == [], "ordinary work"
    client.put(
        f"{API}/detections/{rule['id']}", headers=as_admin, json={**body, "is_enabled": False}
    )
    source = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "To delete", "transport": "http", "parser": "json"}).json()["source"]  # fmt: skip
    client.delete(f"{API}/sources/{source['id']}", headers=as_admin)
    found = {a.title.partition(":")[0]: a for a in watch(services.db, services.alerts)}
    assert set(found) == {"A detection rule was turned off", "A log source was deleted"}
    assert found["A log source was deleted"].severity == "high"
    assert "admin@example.com" in found["A log source was deleted"].description
    assert watch(services.db, services.alerts) == []
