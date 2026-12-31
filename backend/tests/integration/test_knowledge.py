"""Runbooks: who may read them, when the assistant finds them, and that their text is only data."""

from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

API = "/api/v1"
Headers = dict[str, str]


def make(client: TestClient, headers: Headers, **values: Any) -> dict[str, Any]:
    body = {"title": f"Phishing answer {uuid4().hex[:6]}", "body": "Reset the zygomorph token.",
            "kind": "runbook", **values}  # fmt: skip
    made = client.post(f"{API}/documents", headers=headers, json=body)
    assert made.status_code == 201, made.text
    return dict(made.json())


def titles(client: TestClient, headers: Headers, words: str) -> list[str]:
    found = client.get(f"{API}/documents/search", headers=headers, params={"q": words})
    assert found.status_code == 200, found.text
    return [d["title"] for d in found.json()]


def ask(client: TestClient, headers: Headers, question: str) -> dict[str, Any]:
    sent = client.post(f"{API}/assistant/conversations?wait=60", headers=headers,
                       json={"question": question})  # fmt: skip
    assert sent.status_code == 201, sent.text
    return {**sent.json()["messages"][-1]["answer"], "conversation": sent.json()["id"]}


def test_only_approved_and_valid_documents_are_found(
    client: TestClient, as_admin: Headers, as_analyst: Headers
) -> None:
    made = make(client, as_analyst)
    path = f"{API}/documents/{made['id']}"
    assert made["status"] == "draft"
    assert titles(client, as_analyst, "zygomorph") == []
    assert client.post(f"{path}/approve", headers=as_analyst).status_code == 403
    assert client.post(f"{path}/approve", headers=as_admin).json()["status"] == "approved"
    assert titles(client, as_analyst, "how do we answer zygomorph") == [made["title"]]

    # A change is a draft again, until somebody else has looked at it.
    changed = {"title": made["title"], "body": "Reset the zygomorph token twice."}
    again = client.put(path, headers=as_analyst, json=changed).json()
    assert (again["revision"], again["status"]) == (2, "draft")
    assert titles(client, as_analyst, "zygomorph") == []

    old = {**changed, "valid_until": "2020-01-01"}
    client.put(path, headers=as_analyst, json=old)
    client.post(f"{path}/approve", headers=as_admin)
    assert titles(client, as_analyst, "zygomorph") == []
    assert client.post(f"{path}/withdraw", headers=as_analyst).json()["status"] == "withdrawn"
    same = client.post(f"{API}/documents", headers=as_analyst, json=changed)
    assert same.status_code == 409


def test_a_document_is_hidden_from_everybody_without_its_right(
    client: TestClient, as_admin: Headers, as_analyst: Headers, as_viewer: Headers
) -> None:
    made = make(client, as_admin, needs="audit:read", body="Only for the quokkaplan auditors.")
    # The author cannot approve, so this is done as another person would.
    pg = client.app.state.services.pg  # type: ignore[attr-defined]
    pg.run("UPDATE documents SET status = 'approved' WHERE id = %s", [made["id"]])
    assert titles(client, as_admin, "quokkaplan") == [made["title"]]
    assert titles(client, as_analyst, "quokkaplan") == []
    assert client.get(f"{API}/documents/{made['id']}", headers=as_analyst).status_code == 404
    listed = client.get(f"{API}/documents", headers=as_analyst).json()
    assert made["title"] not in [d["title"] for d in listed]
    assert client.get(f"{API}/documents", headers=as_viewer).status_code == 403
    secret = {"title": "x of the auditors", "body": "x", "needs": "audit:read"}
    assert client.post(f"{API}/documents", headers=as_analyst, json=secret).status_code == 403

    found = ask(client, as_admin, "What does our runbook about quokkaplan say?")
    assert found["evidence"][0]["title"] == made["title"]
    hidden = ask(client, as_analyst, "What does our runbook about quokkaplan say?")
    assert hidden["evidence"] == []
    assert made["title"] not in str(hidden)


def test_an_earlier_answer_goes_with_the_right_to_a_document(
    client: TestClient, as_admin: Headers
) -> None:
    from uuid import UUID

    services = client.app.state.services  # type: ignore[attr-defined]
    made = make(client, as_admin, needs="audit:read", body="The narwhalbook is secret.")
    services.pg.run("UPDATE documents SET status = 'approved' WHERE id = %s", [made["id"]])
    found = ask(client, as_admin, "Is there a runbook about narwhalbook?")
    assert "narwhalbook" in str(found["evidence"])
    number = UUID(found["conversation"])
    rights = frozenset({"assistant:use", "cases:read", "logs:read"})
    later = services.soc_assistant.get(number, "admin@example.com", rights)
    assert "narwhalbook is secret" not in later.model_dump_json()


@pytest.mark.parametrize("words", ["'; DROP TABLE documents; --", "a & | !", "<b>", "%%", "\\"])
def test_strange_words_are_only_words(client: TestClient, as_analyst: Headers, words: str) -> None:
    client.get(f"{API}/documents/search", headers=as_analyst, params={"q": words + " zz"})
    assert client.get(f"{API}/documents", headers=as_analyst).status_code == 200
