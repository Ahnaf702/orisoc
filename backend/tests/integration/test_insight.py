"""Dashboards, notebooks and joins, shared indicators, usage, and visits of the provider."""

from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.sharing import pattern
from app.siem.usage import forecast
from tests.integration.conftest import PASSWORD, _headers

API = "/api/v1"
Headers = dict[str, str]
NOW = datetime.now(UTC)
RANGE = {
    "start": (NOW - timedelta(hours=3)).isoformat(),
    "end": (NOW + timedelta(hours=1)).isoformat(),
}


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in (
        "config_records",
        "config_history",
        "shared_indicators",
        "usage_daily",
        "oversight_grants",
    ):
        services.pg.run(f"DELETE FROM {table}")


@pytest.fixture(scope="module")
def events(client: TestClient, as_admin: Headers) -> None:
    key = client.post(f"{API}/sources", headers=as_admin, json={
        "name": "Hunt", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    at = lambda m: (NOW - timedelta(minutes=m)).isoformat()  # noqa: E731
    lines = [
        {
            "time": at(60),
            "action": "logon",
            "outcome": "failure",
            "user": "ann",
            "src_ip": "203.0.113.4",
        },
        {"time": at(58), "action": "process_start", "user": "ann", "process": "whoami"},
        {
            "time": at(60),
            "action": "logon",
            "outcome": "failure",
            "user": "ben",
            "src_ip": "203.0.113.5",
        },
        {"time": at(170), "action": "process_start", "user": "ben", "process": "ls"},
        {
            "time": at(60),
            "action": "logon",
            "outcome": "failure",
            "user": "cid",
            "src_ip": "203.0.113.6",
        },
    ]
    assert client.post(f"{API}/logs", headers={"X-OriSOC-Key": key}, json=lines).status_code in (
        200,
        202,
    )


@pytest.mark.usefixtures("events")
def test_two_searches_compared(client: TestClient, as_analyst: Headers) -> None:
    body = {"first": "action:logon outcome:failure user:ann,ben,cid", "second": "action:process_start user:ann,ben,cid",
            "first_field": "user", "range": RANGE}  # fmt: skip

    def ask(**more: Any) -> list[str]:
        found = client.post(f"{API}/hunting/join", headers=as_analyst, json={**body, **more})
        assert found.status_code == 200, found.text
        return sorted(r["value"] for r in found.json()["rows"])

    assert ask() == ["ann", "ben"]
    assert ask(within_minutes=10) == ["ann"], "ben did it before, and not after"
    assert ask(keep="first_only") == ["cid"]
    assert (
        client.post(
            f"{API}/hunting/join", headers=as_analyst, json={**body, "first_field": "raw"}
        ).status_code
        == 422
    )
    cut = client.post(f"{API}/hunting/join", headers=as_analyst, json={**body, "limit": 1}).json()
    assert cut["is_cut"] is True


@pytest.mark.usefixtures("events")
def test_a_notebook_keeps_its_results(
    client: TestClient, as_analyst: Headers, as_admin: Headers
) -> None:
    cells = [{"kind": "text", "text": "Look for guessing"},
             {"kind": "search", "text": "action:logon outcome:failure user:ann"},
             {"kind": "top", "text": "action:logon user:ann,ben,cid", "field": "src_ip"}]  # fmt: skip
    body = {"name": "Guessing", "question": "Did somebody guess?", "cells": cells, **{
        k: RANGE[k] for k in ("start", "end")}}  # fmt: skip
    made = client.post(f"{API}/notebooks", headers=as_analyst, json=body).json()
    path = f"{API}/notebooks/{made['id']}"
    assert client.post(f"{path}/cells/0/run", headers=as_analyst).status_code == 400
    ran = client.post(f"{path}/cells/1/run", headers=as_analyst).json()
    assert ran["data"]["cells"][1]["result"]["total"] == 1
    assert (
        client.post(f"{path}/cells/2/run", headers=as_analyst).json()["data"]["cells"][2]["result"][
            "total"
        ]
        == 3
    )

    # A person can keep a result, and cannot write one.
    current = client.get(f"{API}/notebooks", headers=as_analyst).json()[0]
    forged = [dict(c) for c in current["data"]["cells"]]
    forged[2] = {**forged[2], "result": {"total": 99, "sha256": "made up"}}
    body |= {"cells": forged, "version": current["version"]}
    saved = client.put(path, headers=as_analyst, json=body).json()
    assert saved["data"]["cells"][1]["result"]["total"] == 1
    assert saved["data"]["cells"][2]["result"] is None
    assert client.put(path, headers=as_admin, json=body).status_code == 409, (
        "somebody saved in between"
    )


@pytest.mark.usefixtures("events")
def test_a_dashboard_about_security(client: TestClient, as_analyst: Headers) -> None:
    panel = {
        "title": "Failed",
        "query": "action:logon outcome:failure user:ann,ben,cid",
        "hours": 4,
        "warn_at": 3,
    }
    made = client.post(
        f"{API}/boards", headers=as_analyst, json={"name": "Night", "panels": [panel]}
    )
    assert made.status_code == 201, made.text
    found = client.post(f"{API}/boards/panel", headers=as_analyst, json=panel).json()
    assert (found["total"], found["before"], found["warn"]) == (3, 0, True)
    top = client.post(
        f"{API}/boards/panel", headers=as_analyst, json={**panel, "show": "top", "field": "user"}
    ).json()
    assert len(top["values"]) == 3
    assert (
        client.post(
            f"{API}/boards/panel", headers=as_analyst, json={**panel, "query": "nofield:x"}
        ).status_code
        == 422
    )


# --- sharing -------------------------------------------------------------------------------------


def test_indicators_for_others(client: TestClient, as_admin: Headers, services: Services) -> None:
    email = f"second-{uuid4().hex[:6]}@example.com"
    client.post(f"{API}/users", headers=as_admin, json={
        "email": email, "display_name": "Second", "role": "admin", "password": PASSWORD})  # fmt: skip
    second = _headers(client, email)
    path = f"{API}/sharing"
    isac = client.post(f"{path}/recipients", headers=as_admin, json={
        "name": "isac", "contact": "team@isac.example", "highest": "amber"}).json()  # fmt: skip
    other = client.post(f"{path}/recipients", headers=as_admin, json={
        "name": "other", "contact": "x@y.example", "highest": "green"}).json()  # fmt: skip
    body = {"kind": "domain", "value": "Evil.Example.net", "description": "Sends malware", "origin": "Own case",
            "marking": "amber", "recipients": ["isac"]}  # fmt: skip

    def refused(**more: Any) -> bool:
        return (
            client.post(f"{path}/indicators", headers=as_admin, json={**body, **more}).status_code
            == 400
        )

    assert refused(recipients=["other"]), "green only"
    assert refused(recipients=["nobody"])
    assert refused(value="files.corp.example"), "our own name"
    assert refused(kind="ip", value="10.0.0.5"), "an internal address"
    made = client.post(f"{path}/indicators", headers=as_admin, json=body).json()

    def feed(who: dict[str, str]) -> list[dict[str, Any]]:
        address = who["address"].partition("/api/v1")[2]
        found = client.get(f"{API}{address}", headers={"Authorization": f"Bearer {who['token']}"})
        assert found.status_code == 200, found.text
        return [o for o in found.json()["objects"] if o["type"] == "indicator"]

    assert feed(isac) == [], "nobody released it"
    decide = f"{path}/indicators/{made['id']}/decision"
    assert client.post(decide, headers=as_admin, json={"share": True}).status_code == 403
    assert client.post(decide, headers=second, json={"share": True}).status_code == 200
    shared = feed(isac)
    assert [(s["pattern"], s["revoked"]) for s in shared] == [
        ("[domain-name:value = 'evil.example.net']", False)
    ]
    assert feed(other) == []
    assert (
        client.get(
            f"{API}/shared/default/isac", headers={"Authorization": "Bearer wrong"}
        ).status_code
        == 404
    )
    assert client.get(f"{API}/shared/default/isac").status_code == 404
    client.post(f"{path}/indicators/{made['id']}/revoke", headers=as_admin)
    assert [s["revoked"] for s in feed(isac)] == [True]
    assert isac["token"] not in client.get(path, headers=as_admin).text


def test_a_value_cannot_leave_its_pattern() -> None:
    assert pattern("url", "http://x/a'b\\c") == "[url:value = 'http://x/a\\'b\\\\c']"


# --- usage ---------------------------------------------------------------------------------------


def days(count: int, step: int) -> list[tuple[date, int]]:
    return [(date(2027, 1, 1) + timedelta(days=n), 1000 + n * step) for n in range(count)]


def test_a_forecast_says_when_it_does_not_know() -> None:
    assert forecast(days(5, 10), 1000)["state"] == "unknown"
    assert forecast(days(20, 0), 1000)["state"] == "stable"
    found = forecast(days(20, 10), 1000)
    assert (found["state"], found["likely_days"]) == ("grows", 100)
    jump = days(20, 10)
    jump[10] = (jump[10][0], jump[10][1] + 50_000)
    assert forecast(jump, 1000)["likely_days"] == 100, "one odd day changes nothing"


@pytest.mark.usefixtures("events")
def test_usage_counts_once(client: TestClient, as_admin: Headers, services: Services) -> None:
    services.usage.collect(datetime.now(UTC).date())
    services.usage.collect(datetime.now(UTC).date())
    found = client.get(f"{API}/usage", headers=as_admin).json()
    assert len(found["days"]) == 1
    assert found["days"][0]["events"] >= 5
    assert found["days"][0]["stored_bytes"] > 0
    assert client.get(f"{API}/usage?month=2027-13", headers=as_admin).status_code == 400
    assert client.get(f"{API}/usage/forecast", headers=as_admin).json()["state"] == "unknown"
    assert client.get(f"{API}/portal", headers=as_admin).json()["sources"]["all"] >= 1
