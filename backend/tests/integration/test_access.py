"""Rights for a time, reviews of access, limits on what people see, and exports of two persons."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from tests.integration.conftest import PASSWORD, _headers

API = "/api/v1"
Headers = dict[str, str]
NOW = datetime.now(UTC)
RANGE = {
    "start": (NOW - timedelta(hours=2)).isoformat(),
    "end": (NOW + timedelta(hours=1)).isoformat(),
}


def forget(services: Services) -> None:
    services.platform.sign_in.forget()
    services.platform.users.forget_sessions()
    services.sight.changed()


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("config_records", "config_history", "elevations", "account_links", "access_reviews",
                  "export_requests", "cases"):  # fmt: skip
        services.pg.run(f"DELETE FROM {table}")
    forget(services)


def person(client: TestClient, as_admin: Headers, role: str) -> tuple[dict[str, Any], Headers]:
    email = f"{role}-{uuid4().hex[:6]}@example.com"
    made = client.post(f"{API}/users", headers=as_admin, json={
        "email": email, "display_name": role, "role": role, "password": PASSWORD})  # fmt: skip
    assert made.status_code == 201, made.text
    return made.json(), _headers(client, email)


ASK = {
    "permissions": ["detections:write"],
    "reason": "Tune a noisy rule",
    "ticket": "CHG-7",
    "minutes": 30,
}


def test_rights_for_a_time(
    client: TestClient, as_admin: Headers, as_viewer: Headers, services: Services
) -> None:
    analyst, mine = person(client, as_admin, "analyst")
    second, other = person(client, as_admin, "admin")
    rule = {"name": "x", "description": "y"}
    assert client.post(f"{API}/lists", headers=mine, json={"name": "abc"}).status_code == 403
    path = f"{API}/access/elevations"
    assert client.post(path, headers=mine, json={**ASK, "ticket": ""}).status_code == 422
    assert (
        client.post(path, headers=mine, json={**ASK, "permissions": ["logs:read"]}).status_code
        == 400
    )
    wanted = client.post(path, headers=mine, json=ASK).json()
    assert wanted["status"] == "waiting"
    decide = f"{path}/{wanted['id']}/decision"
    assert client.post(decide, headers=mine, json={"approve": True}).status_code == 403

    # The administrator turns out to be the same person.
    link = {"person": "E-100"}
    for user in (analyst, second):
        done = client.put(
            f"{API}/access/persons", headers=as_admin, json={"user_id": user["id"], **link}
        )
        assert done.status_code == 204
    assert client.post(decide, headers=other, json={"approve": True}).status_code == 403
    assert client.post(f"{API}/lists", headers=mine, json={"name": "abc"}).status_code == 403

    granted = client.post(decide, headers=as_admin, json={"approve": True}).json()
    assert granted["status"] == "active"
    assert client.post(decide, headers=as_admin, json={"approve": True}).status_code == 409
    assert client.post(f"{API}/lists", headers=mine, json={"name": "abc"}).status_code == 201

    # The time is over, and so is the right, before anything cleans up.
    services.pg.run("UPDATE elevations SET ends_at = now() - interval '1 second'")
    forget(services)
    assert client.post(f"{API}/lists", headers=mine, json={"name": "abd"}).status_code == 403
    listed = client.get(path, headers=as_admin).json()
    assert listed[0]["status"] == "expired"
    services.pg.run("UPDATE elevations SET ends_at = now()")
    activity = client.get(f"{path}/{wanted['id']}/activity", headers=as_admin).json()
    assert "list.create" in [a["action"] for a in activity]
    note = {"note": "Only the list that the ticket names"}
    assert client.post(f"{path}/{wanted['id']}/review", headers=other, json=note).status_code == 403
    assert (
        client.post(f"{path}/{wanted['id']}/review", headers=as_admin, json=note).status_code == 200
    )
    assert rule


def test_rights_end_early_and_old_requests_count_no_more(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    _, mine = person(client, as_admin, "analyst")
    path = f"{API}/access/elevations"
    first = client.post(path, headers=mine, json=ASK).json()["id"]
    client.post(f"{path}/{first}/decision", headers=as_admin, json={"approve": True})
    assert client.post(f"{path}/{first}/give-back", headers=mine).status_code == 200
    assert client.post(f"{API}/lists", headers=mine, json={"name": "abc"}).status_code == 403
    old = client.post(path, headers=mine, json=ASK).json()["id"]
    services.pg.run(
        "UPDATE elevations SET requested_at = now() - interval '2 days' WHERE id = %s", [old]
    )
    assert (
        client.post(f"{path}/{old}/decision", headers=as_admin, json={"approve": True}).status_code
        == 409
    )


def test_a_review_of_access(client: TestClient, as_admin: Headers, services: Services) -> None:
    leaver, old = person(client, as_admin, "analyst")
    token = client.post(f"{API}/api-tokens", headers=as_admin, json={
        "name": f"Old {uuid4().hex[:4]}", "permissions": ["logs:read"], "purpose": "A report"}).json()  # fmt: skip
    review = client.post(
        f"{API}/access/reviews", headers=as_admin, json={"title": "First quarter"}
    ).json()["id"]
    items = client.get(f"{API}/access/reviews/{review}", headers=as_admin).json()
    by_subject = {i["subject"]: i for i in items}
    assert by_subject[leaver["email"]]["facts"]["second_factor"] is False
    assert by_subject[token["token"]["name"]]["facts"]["owner"] == "admin@example.com"
    me = by_subject["admin@example.com"]
    path = f"{API}/access/reviews/items"
    keep = {"decision": "keep", "note": "Needed for the work"}
    assert client.post(f"{path}/{me['id']}", headers=as_admin, json=keep).status_code == 403
    assert client.post(f"{API}/access/reviews/{review}/close", headers=as_admin).status_code == 409
    gone = by_subject[leaver["email"]]
    assert (
        client.post(f"{path}/{gone['id']}", headers=as_admin, json={"decision": "keep"}).status_code
        == 400
    )
    assert (
        client.post(
            f"{path}/{gone['id']}", headers=as_admin, json={"decision": "remove"}
        ).status_code
        == 204
    )
    assert client.get(f"{API}/auth/me", headers=old).status_code == 401
    item = by_subject[token["token"]["name"]]
    client.post(f"{path}/{item['id']}", headers=as_admin, json={"decision": "remove"})
    bearer = {"Authorization": f"Bearer {token['value']}"}
    assert (
        client.post(f"{API}/logs/search", headers=bearer, json={"range": RANGE}).status_code == 401
    )


@pytest.fixture
def two_sources(client: TestClient, as_admin: Headers) -> tuple[str, str]:
    names = []
    for user in ("anna", "omar"):
        name = f"{user} {uuid4().hex[:6]}"
        key = client.post(f"{API}/sources", headers=as_admin, json={
            "name": name, "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
        lines = [{"time": NOW.isoformat(), "action": "process_start", "user": user, "host": f"pc-{user}",
                  "command_line": f"secret-{user}"}]  # fmt: skip
        sent = client.post(f"{API}/logs", headers={"X-OriSOC-Key": key}, json=lines)
        assert sent.status_code in (200, 202)
        names.append(name)
    return names[0], names[1]


def search(client: TestClient, headers: Headers, query: str) -> list[dict[str, Any]]:
    found = client.post(
        f"{API}/logs/search", headers=headers, json={"range": RANGE, "query": query}
    )
    assert found.status_code == 200, found.text
    rows: list[dict[str, Any]] = found.json()["rows"]
    return rows


def test_somebody_sees_only_some_sources(
    client: TestClient, as_admin: Headers, services: Services, two_sources: tuple[str, str]
) -> None:
    user, mine = person(client, as_admin, "analyst")
    anna, omar = two_sources
    query = "action:process_start command_line:secret-*"
    assert {r["user"] for r in search(client, mine, query)} >= {"anna", "omar"}
    scope = {"name": "Branch", "users": [user["email"]], "sources": [anna]}
    assert client.post(f"{API}/access/scopes", headers=mine, json=scope).status_code == 403
    assert client.post(f"{API}/access/scopes", headers=as_admin, json=scope).status_code == 201
    assert {r["source_name"] for r in search(client, mine, query)} == {anna}
    assert search(client, mine, f'source_name:"{omar}"') == []
    values = client.post(
        f"{API}/logs/values?field=user", headers=mine, json={"range": RANGE, "query": query}
    )
    assert "omar" not in values.text
    other = services.db.query(
        f"SELECT event_id FROM {services.db.analytics}.security_events WHERE source_name = {{s:String}}",
        {"s": omar}).rows[0][0]  # fmt: skip
    assert client.get(f"{API}/logs/{other}", headers=mine).status_code == 404
    exported = client.post(
        f"{API}/logs/export", headers=mine, json={"range": RANGE, "query": query}
    )
    assert "secret-anna" in exported.text
    assert "omar" not in exported.text
    # What is made from all logs is closed, and not half open.
    for path in ("alerts", "dashboards/overview", "behavior/entities", "assistant/info"):
        assert client.get(f"{API}/{path}", headers=mine).status_code in (403, 404), path
    assert client.get(f"{API}/alerts", headers=mine).status_code == 403
    assert {r["user"] for r in search(client, as_admin, query)} >= {"anna", "omar"}


def test_hidden_fields_cannot_be_read_or_guessed(
    client: TestClient, as_admin: Headers, services: Services, two_sources: tuple[str, str]
) -> None:
    user, mine = person(client, as_admin, "analyst")
    scope = {"name": "No commands", "users": [user["email"]], "hidden": ["command_line"]}
    assert client.post(f"{API}/access/scopes", headers=as_admin, json={**scope, "hidden": ["timestamp"]}
                       ).status_code == 422  # fmt: skip
    client.post(f"{API}/access/scopes", headers=as_admin, json=scope)
    row = search(client, mine, "action:process_start user:anna")[0]
    assert "secret-anna" not in str(row)
    assert search(client, mine, "command_line:secret-anna") == []
    assert search(client, mine, "secret-anna") == [], "the original holds it too"
    full = client.get(f"{API}/logs/{row['event_id']}", headers=mine)
    assert full.status_code == 200
    assert "secret-anna" not in full.text
    assert client.get(f"{API}/alerts", headers=mine).status_code == 200, (
        "alerts do not keep this field"
    )


def test_cases_in_a_compartment(client: TestClient, as_admin: Headers, services: Services) -> None:
    inside, member = person(client, as_admin, "analyst")
    _, outsider = person(client, as_admin, "analyst")
    body = {"name": "Board", "members": [inside["email"]]}
    assert client.post(f"{API}/access/compartments", headers=as_admin, json=body).status_code == 201
    secret = {"title": "Secret matter", "compartment": "Board"}
    assert client.post(f"{API}/cases", headers=outsider, json=secret).status_code == 400
    made = client.post(f"{API}/cases", headers=member, json=secret)
    assert made.status_code == 201, made.text
    path = f"{API}/cases/{made.json()['id']}"
    for headers in (outsider, as_admin):
        assert client.get(path, headers=headers).status_code == 404
        assert client.patch(path, headers=headers, json={"title": "Mine now"}).status_code == 404
        assert "Secret matter" not in client.get(f"{API}/cases", headers=headers).text
        assert client.get(f"{path}/service-levels", headers=headers).status_code == 404
    assert "Board" in client.get(path, headers=member).text
    # Numbers go on, although this person does not see the last one.
    following = client.post(f"{API}/cases", headers=outsider, json={"title": "Ordinary"}).json()
    assert following["number"] == made.json()["number"] + 1


def test_an_export_of_two_persons(
    client: TestClient, as_admin: Headers, services: Services, two_sources: tuple[str, str]
) -> None:
    _, mine = person(client, as_admin, "analyst")
    policy = {"records": 1000, "sources": [two_sources[0]]}
    assert (
        client.put(f"{API}/access/exports/policy", headers=as_admin, json=policy).status_code == 200
    )
    query = {"range": RANGE, "query": "command_line:secret-*"}
    refused = client.post(f"{API}/logs/export", headers=mine, json=query)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "approval_required")
    asked = client.post(f"{API}/logs/export/requests", headers=mine,
                        json={"query": query, "reason": "For the yearly audit"}).json()  # fmt: skip
    use = f"{API}/logs/export?approval={asked['id']}"
    assert client.post(use, headers=mine, json=query).status_code == 403
    decide = f"{API}/access/exports/{asked['id']}/decision"
    assert client.post(decide, headers=as_admin, json={"approve": True}).status_code == 200
    own = client.get(f"{API}/logs/export/requests", headers=mine).json()
    assert [(r["id"], r["status"]) for r in own] == [(asked["id"], "approved")]
    wider = {**query, "query": ""}
    assert client.post(use, headers=mine, json=wider).status_code == 403
    done = client.post(use, headers=mine, json=query)
    assert done.status_code == 200
    lines = done.text.strip().splitlines()
    assert lines[0].endswith("exported_for")
    assert all(asked["id"][:8] in line for line in lines[1:])
    assert client.post(use, headers=mine, json=query).status_code == 403, "once"


def test_an_auditor_needs_an_engagement(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    user, mine = person(client, as_admin, "auditor")
    me = client.get(f"{API}/auth/me", headers=mine).json()
    assert me["permissions"] == []
    body = {"name": "SOC 2, 2026", "auditors": [user["email"]], "firm": "Example LLP",
            "period_start": (NOW - timedelta(days=90)).isoformat(), "period_end": NOW.isoformat(),
            "access_until": (NOW + timedelta(days=20)).isoformat()}  # fmt: skip
    made = client.post(f"{API}/access/engagements", headers=as_admin, json=body)
    assert made.status_code == 201, made.text
    assert client.get(f"{API}/auth/me", headers=mine).json()["permissions"] == ["audit:evidence"]
    for path in ("alerts", "cases", "users", "controls"):
        assert client.get(f"{API}/{path}", headers=mine).status_code == 403
    client.delete(f"{API}/access/engagements/{made.json()['id']}", headers=as_admin)
    assert client.get(f"{API}/auth/me", headers=mine).json()["permissions"] == []
