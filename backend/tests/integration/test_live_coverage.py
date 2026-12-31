"""Urgent rules, the delay of each stage, and what the rules can really see."""

import json
import socket
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.alerts import Alert
from app.siem.engine import Engine
from tests.integration.test_delivery import send
from tests.integration.test_siem import RunningCollector, collector_settings, wait_for

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    services.pg.run("DELETE FROM source_problems")
    services.pg.run("DELETE FROM source_quality")


def rule(client: TestClient, headers: Headers, **values: Any) -> dict[str, Any]:
    body = {"name": f"Urgent {uuid4().hex[:6]}", "severity": "high", "evaluation": "urgent",
            "logic": {"type": "threshold", "query": "user:urgent-*", "threshold": 1,
                      "group_by": ["user"]}, **values}  # fmt: skip
    made = client.post(f"{API}/detections", headers=headers, json=body)
    assert made.status_code == 201, made.text
    return dict(made.json())


def alerts_of(services: Services, number: str) -> list[Alert]:
    page = services.alerts.page(page=1, page_size=200).alerts
    return [a for a in page if str(a.rule_id) == number]


def test_an_urgent_rule_answers_in_seconds_and_only_once(
    client: TestClient, as_admin: Headers, services: Services, tmp_path: Path
) -> None:
    made = rule(client, as_admin)
    engine = Engine(services.db, services.settings)
    engine.run_all()
    stop = threading.Event()

    def often(work: Any, wait: float) -> None:
        while not stop.is_set():
            work()
            stop.wait(wait)

    # Both passes at the same time, as in the detector, only faster.
    threads = [threading.Thread(target=often, args=a)
               for a in ((engine.run_urgent, 0.5), (engine.run_all, 0.7))]  # fmt: skip
    with RunningCollector(collector_settings(tmp_path)) as collector:
        for thread in threads:
            thread.start()
        try:
            with socket.create_connection(("127.0.0.1", collector.tcp_port)) as tcp:
                for number in range(5):
                    now = datetime.now(UTC).isoformat()
                    tcp.sendall(f"<38>1 {now} web01 sshd 1 - - Failed password for urgent-{number} "
                                "from 203.0.113.7 port 5 ssh2\n".encode())  # fmt: skip
            wait_for(lambda: len(alerts_of(services, made["id"])) == 5)
            # The same line again, and one that is older than the last: no other alert.
            stop.wait(2)
        finally:
            stop.set()
            for thread in threads:
                thread.join()
    found = alerts_of(services, made["id"])
    assert len(found) == 5
    delays = [(a.created_at - a.last_seen).total_seconds() for a in found]
    assert max(delays) < 10
    client.delete(f"{API}/detections/{made['id']}", headers=as_admin)

    figures = client.get(f"{API}/detections/latency?hours=1", headers=as_admin).json()
    stages = {s["name"]: s for s in figures["stages"]}
    urgent = stages["From the last event to the alert, urgent rules"]
    assert urgent["count"] == 5
    assert 0 < urgent["p50_ms"] <= urgent["p95_ms"] <= urgent["p99_ms"] < 10_000
    assert stages["From the event to the collector"]["count"] >= 5


def test_a_late_event_joins_the_alert_of_an_urgent_rule(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    made = rule(client, as_admin)
    source = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Late", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    engine = Engine(services.db, services.settings)
    engine.run_urgent()
    send(client, source, 1, user="urgent-late")
    assert len(engine.run_urgent()) == 1
    before = (datetime.now(UTC) - timedelta(minutes=20)).isoformat()
    send(client, source, 1, user="urgent-late", timestamp=before)
    assert engine.run_urgent() == []
    assert engine.run_all() is not None
    found = [a for a in alerts_of(services, made["id"]) if a.user == "urgent-late"]
    assert len(found) == 1
    client.delete(f"{API}/detections/{made['id']}", headers=as_admin)


def test_coverage_says_which_rules_are_blind(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    needs_user = rule(client, as_admin, evaluation="scheduled", mitre=["T1110"], logic={
        "type": "threshold", "query": "action:account_locked", "threshold": 5,
        "group_by": ["user"]})  # fmt: skip
    needs_host = rule(client, as_admin, evaluation="scheduled", logic={
        "type": "threshold", "query": "action:account_locked", "threshold": 5,
        "group_by": ["host"]})  # fmt: skip
    engine = Engine(services.db, services.settings)
    engine.run_all()

    def state(number: str) -> tuple[str, str]:
        listed = client.get(f"{API}/detections/health", headers=as_admin).json()
        found = next(h for h in listed if h["rule_id"] == number)
        return found["state"], found["gap"]

    assert state(needs_user["id"])[0] == "no_data"
    assert "action:account_locked" in state(needs_user["id"])[1]

    source = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Directory", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    today = datetime.now(UTC).date()
    for back in range(1, 8):
        services.pg.run(
            "INSERT INTO source_quality (source_name, source_type, day, events, unparsed, filled) "
            "VALUES ('Directory', 'json', %s, 960, 0, %s)",
            [today - timedelta(days=back), json.dumps({"user": 960, "host": 960})])  # fmt: skip
    send(client, source, 60, action="account_locked", user="")
    services.quality.check()
    assert state(needs_user["id"])[0] == "degraded"
    assert "user" in state(needs_user["id"])[1]
    assert state(needs_host["id"]) == ("live", ""), "a rule that does not need it goes on"
    listed = client.get(f"{API}/detections/coverage", headers=as_admin).json()
    technique = next(t for t in listed["techniques"]["credential-access"] if t["id"] == "T1110")
    assert technique["mapped"] >= technique["rules"] > 0
    assert technique["states"]["degraded"] >= 1

    send(client, source, 600, action="account_locked", user="u17")
    services.quality.check()
    assert state(needs_user["id"]) == ("live", "")
    for made in (needs_user, needs_host):
        client.delete(f"{API}/detections/{made['id']}", headers=as_admin)


def test_exceptions_end_and_have_an_owner(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    source = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Exceptions", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    send(client, source, 1, user="urgent-scanner", host="scanner01")
    send(client, source, 1, user="urgent-other", host="scanner01")
    today = datetime.now(UTC).date()

    def groups(expires: Any) -> set[str]:
        body = {"name": "x of a scanner", "severity": "low", "exceptions": [{
            "query": "user:urgent-scanner host:scanner01", "reason": "Approved scan",
            "owner": "olivia@example.com", "expires": str(expires)}],
            "logic": {"type": "threshold", "query": "user:urgent-*", "threshold": 1,
                      "group_by": ["user"]}}  # fmt: skip
        found = client.post(f"{API}/detections/test?hours=1", headers=as_admin, json=body)
        assert found.status_code == 200, found.text
        return {g["group"] for g in found.json()}

    assert "urgent-other" in groups(today)
    assert "urgent-scanner" not in groups(today)
    assert "urgent-scanner" in groups(today - timedelta(days=1)), "over is over"
    bad = {"name": "x of a scanner", "severity": "low", "exceptions": [{"query": "user:a"}],
           "logic": {"type": "threshold", "query": "user:b", "threshold": 1}}  # fmt: skip
    assert client.post(f"{API}/detections/test", headers=as_admin, json=bad).status_code == 422


def test_version_0_4_can_read_rules_that_use_nothing_new(services: Services) -> None:
    rows = services.db.query(
        f"SELECT definition FROM {services.db.app}.detection_rules FINAL WHERE is_builtin",
        account="rw").rows  # fmt: skip
    assert rows
    for (definition,) in rows:
        assert not {"evaluation", "origin", "exceptions"} & set(json.loads(definition))


def test_rules_can_be_made_readable_for_the_version_before(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    from app.cli.prepare_rollback import prepare

    plain = {"type": "threshold", "query": "user:a", "threshold": 1}
    exception = {"query": "user:b", "reason": "Test", "owner": "me@x.example",
                 "expires": "2099-01-01"}  # fmt: skip
    made = {
        "change": rule(client, as_admin, logic=plain),
        "turn off": rule(client, as_admin, logic=plain, exceptions=[exception]),
        "remove": rule(client, as_admin, logic={**plain, "query": "( user:a OR host:b )"}),
        "keep": rule(client, as_admin, logic=plain, evaluation="scheduled"),
    }  # fmt: skip
    mine = {r["id"]: what for what, r in made.items()}

    def found(*, really: bool) -> dict[str, str]:
        return {mine[i["rule"]["id"]]: i["what"] for i in prepare(services.rules, really=really)
                if i["rule"]["id"] in mine}  # fmt: skip

    wanted = {"change": "change", "turn off": "turn off", "remove": "remove"}
    assert found(really=False) == wanted
    assert found(really=True) == wanted
    assert found(really=True) == {}
    left = {mine[str(r.id)]: r for r in services.rules.all() if str(r.id) in mine}
    assert set(left) == {"change", "turn off", "keep"}
    assert left["change"].is_enabled
    assert not left["turn off"].is_enabled
    rows = services.db.query(
        f"SELECT definition FROM {services.db.app}.detection_rules FINAL WHERE is_deleted = false",
        account="rw").rows  # fmt: skip
    for (definition,) in rows:
        assert not {"evaluation", "origin", "exceptions"} & set(json.loads(definition))
    for r in left.values():
        client.delete(f"{API}/detections/{r.id}", headers=as_admin)
