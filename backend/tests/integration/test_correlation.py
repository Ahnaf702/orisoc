"""State-based rules, attack chains, clusters and traceability, with both databases."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.detections import RuleInput
from app.siem.engine import Engine
from app.siem.schema import COLUMNS, Origin, as_list, normalize

API = "/api/v1"
Headers = dict[str, str]
NOW = datetime.now(UTC).replace(microsecond=0)


def store(services: Services, events: list[dict[str, Any]]) -> None:
    rows = [
        as_list(normalize(e, origin=Origin("Correlation", "test"), event_id=uuid4(), received_at=NOW,
                          raw=json.dumps(e, default=str))) for e in events
    ]  # fmt: skip
    services.db.insert(f"{services.db.analytics}.security_events", rows, COLUMNS, account="ingest")


def ago(minutes: float) -> datetime:
    return NOW - timedelta(minutes=minutes)


def engine(services: Services) -> Engine:
    return Engine(
        services.db, services.settings, assets=services.assets, behavior=services.behavior
    )


def test_an_account_that_nobody_uses(
    services: Services, as_admin: Headers, client: TestClient
) -> None:
    created = {
        "category": "identity",
        "action": "account_created",
        "outcome": "success",
        "user": "boss",
    }
    logon = {"category": "authentication", "action": "logon", "outcome": "success"}
    store(services, [
        {**created, "target_user": "used", "timestamp": ago(200)},
        {**logon, "user": "used", "timestamp": ago(180)},
        {**created, "target_user": "unused", "timestamp": ago(200)},
        {**created, "target_user": "fresh", "timestamp": ago(20)},
    ])  # fmt: skip
    rule = {
        "name": "Test: account without a first logon", "severity": "low",
        "logic": {"type": "absence", "query": "action:account_created", "by": "target_user",
                  "expected": "action:logon outcome:success", "expected_by": "user",
                  "window_minutes": 120},
    }  # fmt: skip
    assert RuleInput.model_validate(rule)
    made = client.post(f"{API}/detections", json=rule, headers=as_admin)
    assert made.status_code == 201, made.text
    stored = next(r for r in services.rules.all() if r.name == rule["name"])
    alerts, error = engine(services).run_rule(stored, ago(300), NOW)
    assert error == ""
    assert [a.group_key for a in alerts] == ["unused"], "used has a logon, and fresh has time left"
    assert "missing" in alerts[0].evidence[0].label
    again, _ = engine(services).run_rule(stored, ago(300), NOW)
    assert again == [], "the same gap is one alert"


@pytest.fixture(scope="module")
def intrusion(services: Services) -> list[dict[str, Any]]:
    """Guessing, a taken account, passwords from memory, a second server, and encryption."""
    host = {"host": "chain-web", "source_type": "windows"}
    events: list[dict[str, Any]] = [
        {**host, "category": "authentication", "action": "logon", "outcome": "failure", "user": "chainuser",
         "src_ip": "203.0.113.99", "timestamp": ago(90) + timedelta(seconds=i * 5)} for i in range(12)
    ]  # fmt: skip
    events += [
        {**host, "category": "authentication", "action": "logon", "outcome": "success", "user": "chainuser",
         "src_ip": "203.0.113.99", "timestamp": ago(85)},
        {**host, "category": "process", "action": "process_start", "outcome": "success", "user": "chainuser",
         "process": "reg.exe", "command_line": r"reg save hklm\sam c:\temp\s", "timestamp": ago(70)},
        {"source_type": "windows", "category": "authentication", "action": "logon", "outcome": "success",
         "user": "chainuser", "host": "chain-srv", "src_ip": "10.44.7.7", "timestamp": ago(60),
         "fields": {"LogonType": "3"}},
        {"source_type": "windows", "category": "configuration", "action": "service_installed",
         "outcome": "success", "host": "chain-srv", "user": "chainuser",
         "command_line": r"c:\windows\psexesvc.exe", "timestamp": ago(59)},
        {"source_type": "windows", "category": "process", "action": "process_start", "outcome": "success",
         "host": "chain-srv", "user": "chainuser", "process": "vssadmin.exe",
         "command_line": "vssadmin delete shadows /all /quiet", "timestamp": ago(40)},
    ]  # fmt: skip
    store(services, events)
    return events


def test_attack_chain_from_events_to_case(
    client: TestClient, as_analyst: Headers, services: Services, intrusion: list[dict[str, Any]]
) -> None:
    worker = engine(services)
    for rule in services.rules.all():
        if rule.is_enabled and rule.logic.type != "first_seen":
            worker.run_rule(rule, ago(120), NOW)
    raised = services.chains.build(NOW)
    assert len(raised) == 1, [a.title for a in raised]
    assert raised[0].severity == "critical"
    assert "chain-" in raised[0].title
    assert services.chains.build(NOW) == [], "a known chain raises nothing twice"

    listed = client.get(f"{API}/chains", headers=as_analyst).json()
    chain = next(c for c in listed if c["alert_id"] == str(raised[0].id))
    names = [s["tactic"] for s in chain["stages"]]
    assert "credential-access" in names
    assert "impact" in names
    assert "chainuser" in chain["entities"]["user"]
    times = [s["first_seen"] for s in chain["stages"]]
    assert times == sorted(times)
    detail = client.get(f"{API}/chains/{chain['id']}", headers=as_analyst).json()
    assert {a["id"] for a in detail["alerts"]} == set(chain["alert_ids"])
    first = chain["alert_ids"][0]
    assert (
        client.get(f"{API}/chains/by-alert/{first}", headers=as_analyst).json()["id"] == chain["id"]
    )

    opened = client.post(f"{API}/chains/{chain['id']}/case", headers=as_analyst)
    assert opened.status_code == 201, opened.text
    case = opened.json()["case"]
    assert case["alert_count"] == len(chain["alert_ids"]) + 1
    assert (
        client.get(f"{API}/chains/{chain['id']}", headers=as_analyst).json()["case"]["id"]
        == case["id"]
    )
    closed = client.patch(
        f"{API}/chains/{chain['id']}", json={"status": "closed"}, headers=as_analyst
    )
    assert closed.json()["status"] == "closed"
    assert services.chains.build(NOW) == [], "closed stays closed"

    # Another case about the same account.
    store(services, [{"category": "process", "action": "process_start", "outcome": "success",
                      "host": "chain-pc", "user": "chainuser", "source_type": "windows",
                      "process": "wevtutil.exe", "command_line": "wevtutil cl Security",
                      "timestamp": ago(10)}])  # fmt: skip
    rule = next(
        r for r in services.rules.all() if r.name == "Event log cleared from the command line"
    )
    alerts, _ = worker.run_rule(rule, ago(30), NOW)
    second = client.post(f"{API}/cases", headers=as_analyst,
                         json={"title": "Log cleared", "alert_ids": [str(alerts[0].id)]}).json()  # fmt: skip
    related = client.get(f"{API}/cases/{second['id']}/related", headers=as_analyst).json()
    assert related[0]["case"]["id"] == case["id"]
    assert "the same user chainuser" in related[0]["reasons"]


def test_from_event_to_alert(
    client: TestClient, as_analyst: Headers, intrusion: list[dict[str, Any]]
) -> None:
    period = {"start": ago(120).isoformat(), "end": NOW.isoformat()}
    found = client.post(f"{API}/logs/search", headers=as_analyst,
                        json={"range": period, "query": "process:vssadmin.exe host:chain-srv"}).json()  # fmt: skip
    event = found["rows"][0]
    alerts = client.get(f"{API}/logs/{event['event_id']}/alerts", headers=as_analyst).json()
    assert "Shadow copies deleted" in {a["rule_name"] for a in alerts}
    assert "Brute force from one address" not in {a["rule_name"] for a in alerts}


def test_clusters_put_the_unusual_first(
    client: TestClient, as_analyst: Headers, services: Services
) -> None:
    base = {
        "source_type": "clustertest",
        "category": "system",
        "action": "other",
        "outcome": "success",
    }
    events = [
        {**base, "host": f"app-{i % 9}", "user": f"u{i % 20}", "timestamp": ago(50 - i / 20),
         "message": f"Request {i} from 10.0.{i % 200}.7 took {i * 3} ms"} for i in range(600)
    ]  # fmt: skip
    events += [
        {**base, "host": f"app-{i % 9}", "timestamp": ago(50 - i / 20),
         "message": f"Cache entry 0x{i * 7919:08x} removed after {i} seconds"} for i in range(300)
    ]  # fmt: skip
    events.append({**base, "host": "app-3", "timestamp": ago(5), "outcome": "failure",
                   "message": "Kernel module rootkit.ko loaded without a signature"})  # fmt: skip
    store(services, events)
    body = {
        "range": {"start": ago(60).isoformat(), "end": NOW.isoformat()},
        "query": "source_type:clustertest",
    }
    result = client.post(f"{API}/hunts/clusters", json=body, headers=as_analyst).json()
    assert result["events"] == 901
    assert len(result["clusters"]) <= 4, [c["title"] for c in result["clusters"]]
    top = result["clusters"][0]
    assert "rootkit.ko" in top["title"]
    assert any("rare" in r for r in top["reasons"])
    assert top["query"].startswith("source_type:clustertest")
    checked = client.post(f"{API}/logs/search", headers=as_analyst,
                          json={"range": body["range"], "query": top["query"]}).json()  # fmt: skip
    assert checked["total"] == 1, "the search of a cluster finds its events"
    text = {"text": "See hxxp://bad[.]example/x and 203.0.113[.]5"}
    found = client.post(f"{API}/hunts/extract", json=text, headers=as_analyst).json()
    assert (found["url"], found["ip"]) == (["http://bad.example/x"], ["203.0.113.5"])
