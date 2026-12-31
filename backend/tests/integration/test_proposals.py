"""Reviewed changes of rules: imports, comparison, trial, approval, rollback and tuning."""

from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import pytest
import yaml
from fastapi.testclient import TestClient

from app.api.deps import Services
from tests.integration.test_delivery import send

API = "/api/v1"
PATH = f"{API}/detection-proposals"
Headers = dict[str, str]


@pytest.fixture(scope="module")
def as_engineer(client: TestClient, as_admin: Headers) -> Headers:
    """A second person who may change rules."""
    role = {"description": "", "permissions": ["detections:read", "detections:write",
            "alerts:read", "logs:read"]}  # fmt: skip
    assert client.put(f"{API}/roles/engineer", headers=as_admin, json=role).status_code == 200
    user = {"email": "engineer@example.com", "display_name": "E", "role": "engineer",
            "password": "engineer-password-1"}  # fmt: skip
    assert client.post(f"{API}/users", headers=as_admin, json=user).status_code == 201
    token = client.post(f"{API}/auth/token", json={
        "email": user["email"], "password": user["password"]}).json()["access_token"]  # fmt: skip
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def source(client: TestClient, as_admin: Headers) -> str:
    made = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Servers", "transport": "http", "parser": "json"})  # fmt: skip
    return str(made.json()["key"])


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    services.pg.run("DELETE FROM rule_proposals")


def sigma(option: str, **changes: Any) -> str:
    return yaml.safe_dump({
        "title": f"Test program {option}", "id": str(uuid4()), "status": "stable", "level": "high",
        "logsource": {"category": "process_creation"}, "author": "Test author",
        "detection": {"s": {"CommandLine|contains": option}, "condition": "s"}, **changes,
    }, sort_keys=False)  # fmt: skip


def counts(client: TestClient, headers: Headers) -> tuple[int, int, int]:
    return (client.get(f"{API}/alerts", headers=headers).json()["total"],
            client.get(f"{API}/cases", headers=headers).json()["total"],
            len(client.get(f"{API}/messages", headers=headers).json()))  # fmt: skip


def run(client: TestClient, key: str, count: int = 1, **values: Any) -> None:
    send(client, key, count, action="process_start", category="process", outcome="success",
         **{"src_ip": "", **values})  # fmt: skip


def test_an_imported_rule_from_the_file_to_the_rollback(
    client: TestClient, as_admin: Headers, as_engineer: Headers, services: Services, source: str
) -> None:
    option = f"opt{uuid4().hex[:6]}"
    run(client, source, command_line=f"tool --{option} now", host="web01")
    text, before = sigma(option), counts(client, as_admin)

    def load(text: str, *, dry_run: bool = False) -> dict[str, Any]:
        body = {"text": text, "file_name": "a.yml", "dry_run": dry_run}
        sent = client.post(f"{PATH}/sigma", headers=as_engineer, json=body)
        assert sent.status_code == 200, sent.text
        return dict(sent.json()[0])

    seen = load(text, dry_run=True)
    assert (seen["result"], seen["proposal_id"]) == ("new", None)
    assert seen["needs"] == {"CommandLine": "command_line"}
    first = load(text)
    again = load(text)
    assert (first["result"], again["result"]) == ("new", "same")
    assert first["proposal_id"] == again["proposal_id"]
    number = first["proposal_id"]
    proposal = client.get(f"{PATH}/{number}", headers=as_engineer).json()
    assert proposal["comparison"]["added"] == 1
    assert proposal["comparison"]["added_examples"][0]["group"] == "web01"
    assert proposal["evidence"]["origin"]["author"] == "Test author"

    # Not by the same person, and nothing has happened yet.
    assert client.post(f"{PATH}/{number}/approve", headers=as_engineer, json={}).status_code == 403
    rules = client.get(f"{API}/detections", headers=as_admin).json()
    assert option not in str(rules)
    assert counts(client, as_admin) == before

    # A trial writes its matches down, and raises nothing.
    trial = client.post(f"{PATH}/{number}/trial?days=3", headers=as_admin).json()
    assert trial["status"] == "trial"
    run(client, source, command_line=f"tool --{option} again", host="web02")
    assert services.proposals.run_trials() == 1
    services.proposals.run_trials()
    hits = client.get(f"{PATH}/{number}", headers=as_admin).json()["trial_hits"]
    assert sorted(h["group"] for h in hits) == ["web01", "web02"]
    assert counts(client, as_admin) == before

    done = client.post(f"{PATH}/{number}/approve", headers=as_admin, json={"note": "good"}).json()
    assert (done["status"], done["decided_by"]) == ("approved", "admin@example.com")
    rule = next(r for r in client.get(f"{API}/detections", headers=as_admin).json()
                if option in str(r["logic"]))  # fmt: skip
    assert rule["is_enabled"]
    assert rule["origin"]["format"] == "sigma"
    assert load(text)["result"] == "same", "one logical rule, however often it is imported"

    # A newer revision of the same rule changes this one, and does not add another.
    newer = yaml.safe_load(text)
    newer["detection"]["s"]["CommandLine|contains"] = [option, "zzz"]
    update = load(yaml.safe_dump(newer))
    assert update["result"] == "update"
    client.post(f"{PATH}/{update['proposal_id']}/approve", headers=as_admin, json={})
    mine = [r for r in client.get(f"{API}/detections", headers=as_admin).json()
            if option in str(r["logic"])]  # fmt: skip
    assert [r["id"] for r in mine] == [rule["id"]]
    assert "zzz" in mine[0]["logic"]["query"]
    back = client.post(f"{PATH}/{update['proposal_id']}/roll-back", headers=as_admin,
                       json={"note": "too wide"})  # fmt: skip
    assert back.status_code == 200, back.text
    mine = [r for r in client.get(f"{API}/detections", headers=as_admin).json()
            if option in str(r["logic"])]  # fmt: skip
    assert mine[0]["logic"] == rule["logic"]
    assert (mine[0]["name"], mine[0]["severity"]) == (rule["name"], rule["severity"])
    client.delete(f"{API}/detections/{rule['id']}", headers=as_admin)


def test_a_rule_that_cannot_be_written_stays_a_candidate(
    client: TestClient, as_admin: Headers, as_engineer: Headers
) -> None:
    text = sigma("x", detection={"s": {"CommandLine|re": "a.*b"}, "condition": "s"})
    body = {"text": text, "dry_run": False}
    found = client.post(f"{PATH}/sigma", headers=as_engineer, json=body).json()[0]
    assert found["result"] == "unsupported"
    assert "modifier re" in found["problems"][0]
    number = found["proposal_id"]
    for what in ("approve", "trial"):
        refused = client.post(f"{PATH}/{number}/{what}", headers=as_admin, json={})
        assert refused.status_code == 400
        assert "modifier re" in refused.text
    again = client.post(f"{PATH}/sigma", headers=as_engineer, json=body).json()[0]
    assert again["proposal_id"] == number


def close(client: TestClient, headers: Headers, number: str, status: str) -> None:
    done = client.patch(f"{API}/alerts/{number}", headers=headers,
                        json={"status": status, "assignee": "analyst@example.com"})  # fmt: skip
    assert done.status_code == 200, done.text


def test_harmless_alerts_become_a_proposal_that_keeps_real_ones(
    client: TestClient, as_admin: Headers, as_engineer: Headers, as_analyst: Headers,
    services: Services, source: str,
) -> None:  # fmt: skip
    mark = f"scan{uuid4().hex[:6]}"
    body = {"name": f"Scanner {mark}", "severity": "high", "suppress_minutes": 0, "logic": {
        "type": "threshold", "query": f"command_line:*{mark}*", "threshold": 1,
        "group_by": ["process"]}}  # fmt: skip
    rule = client.post(f"{API}/detections", headers=as_admin, json=body).json()
    for number in range(4):  # four times harmless, each with another program
        run(client, source, command_line=f"x {mark}", user="svc-scan", host="scanner01",
            process=f"p{number}.exe")  # fmt: skip
    run(client, source, command_line=f"x {mark}", user="mallory", host="scanner01",
        process="bad.exe")  # fmt: skip
    services.engine.run_all()
    page = services.alerts.page(page=1, page_size=200).alerts
    alerts = [a for a in page if str(a.rule_id) == rule["id"]]
    assert len(alerts) == 5
    harmless = [a for a in alerts if a.user == "svc-scan"]
    real = next(a for a in alerts if a.user == "mallory")
    for alert in harmless[:2]:
        close(client, as_analyst, str(alert.id), "false_positive")
    assert services.proposals.suggest() == [], "two are not enough"
    for alert in harmless[2:]:
        close(client, as_analyst, str(alert.id), "false_positive")
    case = client.post(f"{API}/cases", headers=as_analyst, json={
        "title": "Real one", "severity": "high", "alert_ids": [str(real.id)]}).json()  # fmt: skip
    closed = client.patch(f"{API}/cases/{case['id']}", headers=as_analyst, json={
        "status": "closed", "resolution": "true_positive", "closing_note": "It was real."})  # fmt: skip
    assert closed.status_code == 200, closed.text

    made = client.post(f"{PATH}/suggest", headers=as_engineer).json()
    assert [p["evidence"]["query"] for p in made] == ["user:svc-scan host:scanner01"]
    proposal = made[0]
    assert proposal["evidence"]["harmless"] == 4
    assert (proposal["comparison"]["removed"], proposal["comparison"]["lost_confirmed"]) == (4, [])
    exception = proposal["proposed"]["exceptions"][0]
    assert exception["owner"] == "analyst@example.com"
    assert exception["expires"] > "2026"
    assert client.post(f"{PATH}/suggest", headers=as_engineer).json() == [], "asked once"
    current = next(r for r in client.get(f"{API}/detections", headers=as_admin).json()
                   if r["id"] == rule["id"])  # fmt: skip
    assert current["exceptions"] == [], "nothing changes by itself"

    # A wider change would hide the real one, and that has to be said aloud.
    wide = {**body, "exceptions": [{"query": "host:scanner01", "reason": "It is a scanner",
            "owner": "engineer@example.com", "expires": "2099-01-01"}]}  # fmt: skip
    risky = client.post(PATH, headers=as_engineer, json={
        "rule_id": rule["id"], "reason": "Less noise", "proposed": wide}).json()  # fmt: skip
    lost = risky["comparison"]["lost_confirmed"]
    assert [a["alert_id"] for a in lost] == [str(real.id)]
    refused = client.post(f"{PATH}/{risky['id']}/approve", headers=as_admin, json={})
    assert refused.status_code == 409
    assert "confirmed as real" in refused.text
    said = {"note": "Hides a real attack"}
    rejected = client.post(f"{PATH}/{risky['id']}/reject", headers=as_admin, json=said).json()
    assert (rejected["status"], rejected["decision"]) == ("rejected", "Hides a real attack")

    approve = client.post(f"{PATH}/{proposal['id']}/approve", headers=as_admin, json={})
    assert approve.status_code == 200, approve.text
    run(client, source, command_line=f"x {mark}", user="svc-scan", host="scanner01",
        process="p9.exe")  # fmt: skip
    run(client, source, command_line=f"x {mark}", user="eve", host="scanner01", process="p8.exe")
    found = [a.user for a in services.engine.run_all() if str(a.rule_id) == rule["id"]]
    assert found == ["eve"]
    client.post(f"{PATH}/{proposal['id']}/roll-back", headers=as_admin, json={"note": "Test"})
    current = next(r for r in client.get(f"{API}/detections", headers=as_admin).json()
                   if r["id"] == rule["id"])  # fmt: skip
    assert current["exceptions"] == []


def test_a_proposal_for_a_rule_that_changed_since_is_not_approved(
    client: TestClient, as_admin: Headers, as_engineer: Headers, as_analyst: Headers
) -> None:
    body = {"name": f"Moving {uuid4().hex[:6]}", "severity": "low", "logic": {
        "type": "threshold", "query": "user:nobody", "threshold": 1}}  # fmt: skip
    rule = client.post(f"{API}/detections", headers=as_admin, json=body).json()
    change = {"rule_id": rule["id"], "reason": "Higher", "proposed": {**body, "severity": "high"}}
    assert client.post(PATH, headers=as_analyst, json=change).status_code == 403
    made = client.post(PATH, headers=as_engineer, json=change).json()
    assert client.put(f"{API}/detections/{rule['id']}", headers=as_admin,
                      json={**body, "severity": "medium"}).status_code == 200  # fmt: skip
    refused = client.post(f"{PATH}/{made['id']}/approve", headers=as_admin, json={})
    assert refused.status_code == 409
    client.post(f"{PATH}/{made['id']}/compare?hours=24", headers=as_engineer)
    done = client.post(f"{PATH}/{made['id']}/approve", headers=as_admin, json={})
    assert done.status_code == 200
    same = {**change, "proposed": {**body, "severity": "high"}}
    assert client.post(PATH, headers=as_engineer, json=same).status_code == 400
