"""The eight workflows: evidence first, a checked draft after, and a person who decides."""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.ai.soc.workflows import WORKFLOWS
from app.api.deps import Services
from tests.integration.test_assistant import API, Headers, Models, add, policy, reply
from tests.integration.test_assistant import demo as demo
from tests.integration.test_assistant import models as models


@pytest.fixture(scope="module")
def subjects(client: TestClient, as_analyst: Headers, demo: list[Any]) -> dict[str, Any]:
    alert = max(demo, key=lambda a: a.risk_score)
    sent = client.post(f"{API}/cases", headers=as_analyst, json={
        "title": "Workflow case", "severity": "high", "alert_ids": [str(alert.id)]})  # fmt: skip
    if sent.status_code == 201:
        made = sent.json()
    else:  # the alert already has a case, made by a rule
        found = client.get(f"{API}/alerts/{alert.id}", headers=as_analyst).json()
        made = client.get(f"{API}/cases/{found['case_id']}", headers=as_analyst).json()
    return {"alert": str(alert.id), "case": made["number"]}


def start(client: TestClient, headers: Headers, name: str, body: dict[str, Any]) -> dict[str, Any]:
    made = client.post(f"{API}/assistant/workflows/{name}", headers=headers, json=body)
    assert made.status_code == 201, made.text
    found: dict[str, Any] = made.json()
    return found


def body_of(name: str, subjects: dict[str, Any]) -> dict[str, Any]:
    return {
        "triage": {"alert": subjects["alert"]}, "investigation": {"alert": subjects["alert"]},
        "hunt_plan": {"technique": "T1110"}, "detection": {"rule": "ORI-AUTH-001"},
        "case": {"case": subjects["case"]}, "response": {"case": subjects["case"]},
        "intelligence": {"indicators": "Seen: 203.0.113.45"}, "report": {"hours": 168},
    }[name]  # fmt: skip


@pytest.mark.parametrize("name", list(WORKFLOWS))
def test_every_workflow_without_a_model(
    client: TestClient, as_analyst: Headers, subjects: dict[str, Any], name: str
) -> None:
    content = start(client, as_analyst, name, body_of(name, subjects))["content"]
    assert content["written_by"] == "rules"
    assert not content["abstained"]
    assert content["facts"], content
    refs = {e["ref"] for e in content["evidence"]}
    assert all(set(f["refs"]) <= refs and f["refs"] for f in content["facts"])


def test_a_workflow_needs_its_subject_and_rights(
    client: TestClient, as_analyst: Headers, as_viewer: Headers
) -> None:
    missing = client.post(f"{API}/assistant/workflows/triage", headers=as_analyst, json={})
    assert missing.status_code == 400
    assert (
        client.post(f"{API}/assistant/workflows/report", headers=as_viewer, json={}).status_code
        == 403
    )
    assert (
        client.post(f"{API}/assistant/workflows/payments", headers=as_analyst, json={}).status_code
        == 422
    )


def test_nothing_is_said_without_evidence(
    client: TestClient, as_admin: Headers, as_analyst: Headers, models: Models
) -> None:
    add(client, as_admin, "near", is_local=True)
    models.handlers["near.test"] = lambda _: reply({"headline": "Attack!", "facts": []})
    content = start(client, as_analyst, "case", {"case": 999_999})["content"]
    assert content["abstained"]
    assert content["missing"]
    assert models.requests == [], "no model is asked about nothing"


def test_a_model_writes_and_the_server_checks(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services,
    models: Models, subjects: dict[str, Any],
) -> None:  # fmt: skip
    """An instruction in a log and invented evidence change nothing."""
    said = {
        "headline": "The sign-ins look like guessing.",
        "facts": [{"text": "Logons failed.", "refs": ["e1"]},
                  {"text": "The database was copied.", "refs": ["e99"]},
                  {"text": "The address 198.18.7.7 took part.", "refs": ["e1"]}],
        "hypotheses": [{"text": "A password may be known.", "refs": ["e1"]}],
        "advice": [{"text": "Ask the user.", "refs": ["e1"]}],
        "action": {"tool": "disable_user", "args": {"user": "alice"}},
    }  # fmt: skip
    models.handlers["far.test"] = lambda _: reply(said)
    add(client, as_admin, "far")
    policy(client, as_admin, share_alerts=True, share_events=True)
    draft = start(client, as_analyst, "triage", {"alert": subjects["alert"]})
    content = draft["content"]
    assert (content["written_by"], content["provider"]) == ("model", "far")
    assert [f["text"] for f in content["facts"]] == ["Logons failed."]
    assert content["removed"] == 2
    assert content["prompt_version"]
    actions = services.pg.one("SELECT count(*) AS n FROM response_actions")
    assert actions == {"n": 0}

    path = f"{API}/assistant/drafts/{draft['id']}/decision"
    assert client.post(path, headers=as_admin, json={"status": "accepted"}).status_code == 409, (
        "not theirs"
    )
    assert client.post(path, headers=as_analyst, json={"status": "edited"}).status_code == 400
    edited = {"status": "edited", "correction": "It was a test.", "reason": "Planned"}
    assert client.post(path, headers=as_analyst, json=edited).status_code == 200
    assert client.post(path, headers=as_analyst, json=edited).status_code == 409
    quality = client.get(f"{API}/assistant/drafts/quality", headers=as_admin).json()
    row = next(q for q in quality if q["provider"] == "far")
    assert (row["edited"], row["removed"]) == (1, 2)


def test_hosted_models_without_the_right_to_alerts_get_nothing(
    client: TestClient,
    as_admin: Headers,
    as_analyst: Headers,
    models: Models,
    subjects: dict[str, Any],
) -> None:
    add(client, as_admin, "far")
    policy(client, as_admin, share_alerts=False)
    content = start(client, as_analyst, "triage", {"alert": subjects["alert"]})["content"]
    assert content["written_by"] == "rules"
    assert "approved" in content["note"]
    assert models.requests == []
