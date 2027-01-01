"""Tests of controls with samples, an auditor with one period, and a signed file."""

import base64
import json
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.assurance import POPULATIONS, draw
from tests.integration.conftest import PASSWORD, _headers
from tests.integration.test_holds import verifier

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("control_tests", "controls", "config_records", "config_history"):
        services.pg.run(f"DELETE FROM {table}")


@pytest.fixture(scope="module")
def second(client: TestClient, as_admin: Headers) -> Headers:
    email = f"second-{uuid4().hex[:6]}@example.com"
    client.post(f"{API}/users", headers=as_admin, json={
        "email": email, "display_name": "Second", "role": "admin", "password": PASSWORD})  # fmt: skip
    return _headers(client, email)


def soc2(client: TestClient, as_admin: Headers, number: str) -> dict[str, Any]:
    client.post(f"{API}/controls/templates/SOC 2", headers=as_admin)
    found = client.get(f"{API}/controls", headers=as_admin).json()
    return next(c for c in found if c["control"] == number)


def test_the_same_seed_draws_the_same_sample() -> None:
    items = [{"id": str(n)} for n in range(1000)]
    first = draw(items, "seed", 25)
    assert first == draw(list(reversed(items)), "seed", 25)
    assert first != draw(items, "other", 25)
    assert len({i["id"] for i in first}) == 25


def test_every_population_can_be_read(services: Services) -> None:
    now = datetime.now(UTC)
    for name in POPULATIONS:
        services.assurance.population(name, now - timedelta(days=30), now)


def test_a_test_of_a_control(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:
    control = soc2(client, as_admin, "CC6.2")
    start = datetime.now(UTC) - timedelta(days=1)
    for _ in range(3):
        client.post(f"{API}/users", headers=as_admin, json={
            "email": f"new-{uuid4().hex[:6]}@example.com", "display_name": "New", "role": "viewer",
            "password": PASSWORD})  # fmt: skip
    path, end = f"{API}/assurance/tests", datetime.now(UTC)
    period = {"start": start.isoformat(), "end": end.isoformat()}
    body = {
        "control_id": control["id"],
        "kind": "operation",
        "population": "accounts_created",
        "sample_size": 2,
        **period,
    }
    future = {**body, "end": (end + timedelta(days=2)).isoformat()}
    assert client.post(path, headers=as_admin, json=future).status_code == 400
    test = client.post(path, headers=as_admin, json=body).json()
    assert test["population"] >= 3
    assert len(test["sample"]) == 2
    result = f"{path}/{test['id']}/result"
    items = [{"id": i["id"], "result": "ok"} for i in test["sample"]]
    note = {"note": "Compared with the requests of the personnel office"}
    assert (
        client.post(result, headers=as_admin, json={"items": items[:1], **note}).status_code == 400
    )
    items[0]["result"] = "exception"
    assert client.post(result, headers=as_admin, json={"items": items, **note}).status_code == 400
    items[0]["note"] = "There is no request"
    assert client.post(result, headers=as_admin, json={"items": items, **note}).status_code == 400
    due = (end + timedelta(days=10)).date().isoformat()
    done = client.post(
        result,
        headers=as_admin,
        json={"items": items, **note, "action": "Ask for it", "action_due": due},
    )
    assert done.json()["result"] == "exception", done.text
    assert client.post(f"{path}/{test['id']}/review", headers=as_admin).status_code == 403
    assert client.post(f"{path}/{test['id']}/review", headers=second).status_code == 200

    state = client.get(
        f"{API}/assurance", headers=as_admin, params={**period, "framework": "SOC 2"}
    ).json()
    row = next(c for c in state["controls"] if c["control"]["control"] == "CC6.2")
    assert row["state"] == "gaps"
    assert "An exception is open." in row["gaps"]
    assert "Nobody tested the design in this period." in row["gaps"]
    assert state["counts"]["tested"] == 0, "nothing is good because nobody looked"
    assert "not a certificate" in state["statement"]


def test_nothing_to_test_is_not_a_pass(client: TestClient, as_admin: Headers) -> None:
    control = soc2(client, as_admin, "C1.1")
    old = datetime(2020, 1, 1, tzinfo=UTC)
    test = client.post(f"{API}/assurance/tests", headers=as_admin, json={
        "control_id": control["id"], "kind": "operation", "population": "exports",
        "start": old.isoformat(), "end": (old + timedelta(days=30)).isoformat()}).json()  # fmt: skip
    assert test["result"] == "not_testable"
    assert client.post(f"{API}/assurance/tests/{test['id']}/result", headers=as_admin,
                       json={"note": "It looks fine to me"}).status_code == 409  # fmt: skip


def test_an_auditor_and_the_file_of_a_period(
    client: TestClient, as_admin: Headers, services: Services, tmp_path: Path
) -> None:
    soc2(client, as_admin, "CC7.2")
    client.post(
        f"{API}/third-parties", headers=as_admin, json={"name": "Cloud", "service": "Hosting"}
    )
    now = datetime.now(UTC)
    email = f"auditor-{uuid4().hex[:6]}@example.com"
    client.post(f"{API}/users", headers=as_admin, json={
        "email": email, "display_name": "Auditor", "role": "auditor", "password": PASSWORD})  # fmt: skip
    auditor = _headers(client, email)
    period = {"start": (now - timedelta(days=30)).isoformat(), "end": now.isoformat()}
    assert client.get(f"{API}/assurance", headers=auditor, params=period).status_code == 403
    client.post(f"{API}/access/engagements", headers=as_admin, json={
        "name": "2026", "auditors": [email], "period_start": period["start"], "period_end": period["end"],
        "access_until": (now + timedelta(days=5)).isoformat()})  # fmt: skip
    assert client.get(f"{API}/assurance", headers=auditor, params=period).status_code == 200
    wider = {**period, "start": (now - timedelta(days=60)).isoformat()}
    assert client.get(f"{API}/assurance", headers=auditor, params=wider).status_code == 403
    assert client.post(f"{API}/assurance/tests", headers=auditor, json={}).status_code == 403
    done = client.get(
        f"{API}/assurance/bundle", headers=auditor, params={**period, "framework": "SOC 2"}
    )
    assert done.status_code == 200, done.text
    with zipfile.ZipFile(BytesIO(done.content)) as file:
        assert "not a certificate" in file.read("README.txt").decode()
        controls = json.loads(file.read("controls.json"))
        assert all(c["gaps"] for c in controls), "missing evidence is named"
        assert json.loads(file.read("companies.json"))[0]["gaps"]
    path = tmp_path / "period.zip"
    path.write_bytes(done.content)
    key = client.get(f"{API}/evidence/keys", headers=as_admin).json()[0]["public_key"]
    assert verifier().check(path, base64.b64decode(key)) == []
