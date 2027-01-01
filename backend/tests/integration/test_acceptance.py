"""The acceptance scenarios of version 0.6 that cross several parts. The others are in the tests of
their part: docs/capabilities.yml says which test belongs to which scenario."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.detector import Worker
from tests.integration.test_assistant import API, Headers, Models, add, policy, reply
from tests.integration.test_assistant import models as models
from tests.integration.test_tenants import tenants as tenants


@pytest.fixture
def worker(services: Services) -> Worker:
    return Worker(services.settings, services.db, services.pg)


def source(client: TestClient, headers: Headers) -> str:
    made = client.post(f"{API}/sources", headers=headers, json={
        "name": f"Core {uuid4().hex[:6]}", "transport": "http", "parser": "banking"})  # fmt: skip
    assert made.status_code == 201, made.text
    key: str = made.json()["key"]
    return key


def send(client: TestClient, key: str, events: list[dict[str, Any]], **headers: str) -> None:
    now = datetime.now(UTC)
    lines = [{"system": "core_banking", "currency": "BDT", "time": (now - timedelta(seconds=120 - i)).isoformat(), **e}
             for i, e in enumerate(events)]  # fmt: skip
    sent = client.post(f"{API}/logs", headers={"X-OriSOC-Key": key, **headers}, json=lines)
    assert sent.status_code == 200, sent.text


def fraud(checker: str = "checker9", **more: Any) -> list[dict[str, Any]]:
    return [
        {"bank_event": "role.changed", "actor": "dba7", "subject": checker, "role": "approver", **more},
        {"bank_event": "payment.created", "transaction": "FT-1", "actor": "maker1", "initiator": "maker1",
         "amount": "250000"},
        {"bank_event": "payment.approved", "transaction": "FT-1", "actor": checker, "initiator": "maker1",
         "approver": checker, "amount": "250000"},
    ]  # fmt: skip


RULE = "Large payment approved soon after the person got more rights"


def test_1_the_case_names_the_right_people_and_no_other_tenant(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, worker: Worker,
    tenants: dict[str, Headers],
) -> None:  # fmt: skip
    """The same numbers and names exist in a second tenant, where the change of rights was approved."""
    send(client, source(client, as_admin), fraud())
    send(client, source(client, tenants["acme"]), fraud(exception="CHG-12"))
    acme = services.platform.services("acme")
    assert RULE not in {
        a.rule_name for a in Worker(acme.settings, acme.db, acme.pg).tick() if "checker9" in a.title
    }
    found = [a for a in worker.tick() if a.rule_name == RULE]
    assert [set(a.entities["user"]) for a in found] == [{"checker9", "dba7"}]

    case = client.post(f"{API}/cases", headers=as_analyst, json={
        "title": "Unusual approval", "description": "", "alert_ids": [str(found[0].id)]}).json()  # fmt: skip
    steps = []
    for proof in found[0].evidence:
        page = client.post(f"{API}/logs/search", headers=as_analyst, json={"query": proof.query, "range": {
            "start": (proof.start - timedelta(seconds=1)).isoformat(), "end": (proof.end + timedelta(seconds=1)).isoformat()}}).json()  # fmt: skip
        steps += [(r["event_id"], r["action"], r["user"]) for r in page["rows"]]
    approval = next(s for s in steps if s[1:] == ("payment_approved", "checker9"))
    event = client.get(f"{API}/logs/{approval[0]}", headers=as_analyst).json()
    assert event["fields"]["initiator"] == "maker1", "who entered, and who approved"
    inside = client.get(f"{API}/cases/{case['id']}", headers=tenants["acme"])
    assert inside.status_code == 404
    assert client.get(f"{API}/alerts/{found[0].id}", headers=tenants["acme"]).status_code == 404


@pytest.mark.parametrize(
    "broken",
    [
        httpx.Response(429, headers={"retry-after": "60"}),
        httpx.Response(200, text="{not json"),
        httpx.Response(401, json={"error": "expired key"}),
        httpx.ReadTimeout("slow"),
        "budget",
    ],
    ids=["rate limit", "invalid answer", "expired key", "timeout", "no budget"],
)
def test_3_everything_else_goes_on_when_the_model_fails(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, worker: Worker,
    models: Models, broken: httpx.Response | Exception | str,
) -> None:  # fmt: skip
    def answer(_: httpx.Request) -> httpx.Response:
        if isinstance(broken, Exception):
            raise broken
        return broken if isinstance(broken, httpx.Response) else reply("never asked")

    models.handlers["far.test"] = answer
    add(client, as_admin, "far", retries=2, price_in=1000, price_out=1000, max_tokens=5000,
        budget_month=0.01 if broken == "budget" else 0)  # fmt: skip
    policy(client, as_admin, share_alerts=True, share_events=True, share_aggregates=True)

    send(client, source(client, as_admin), fraud(f"checker{uuid4().hex[:5]}"))
    found = [a for a in worker.tick() if a.rule_name == RULE]
    assert len(found) == 1, "the rules do not wait for a model"
    draft = client.post(
        f"{API}/assistant/workflows/triage", headers=as_analyst, json={"alert": str(found[0].id)}
    )
    assert draft.status_code == 201, draft.text
    content = draft.json()["content"]
    assert content["written_by"] == "rules"
    assert content["facts"], "the draft still has the facts"
    assert content["note"], "and says why no model wrote it"
    made = client.post(f"{API}/cases", headers=as_analyst, json={
        "title": "Goes on", "description": "", "alert_ids": [str(found[0].id)]})  # fmt: skip
    assert made.status_code == 201
    assert len(models.requests) <= 3, "at most the first try and two more"
    assert len(models.requests) == 0 or broken != "budget"


def test_5_the_same_batch_twice(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, worker: Worker
) -> None:
    """A batch that is sent again counts once. Two real payments of the same amount stay two."""
    key, mark = source(client, as_admin), f"clerk{uuid4().hex[:6]}"
    batch = [{"bank_event": "payment.created", "transaction": t, "actor": mark, "initiator": mark, "amount": "500",
              "time": datetime.now(UTC).isoformat()} for t in ("FT-8", "FT-9")]  # fmt: skip
    batch += [
        {
            "bank_event": "audit.stopped",
            "actor": mark,
            "host": mark,
            "time": datetime.now(UTC).isoformat(),
        }
    ]
    for _ in range(2):
        send(client, key, batch, **{"Idempotency-Key": f"{mark}-1"})
    page = client.post(f"{API}/logs/search", headers=as_analyst, json={"query": f"user:{mark}", "range": {
        "start": (datetime.now(UTC) - timedelta(hours=1)).isoformat(), "end": (datetime.now(UTC) + timedelta(hours=1)).isoformat()}})  # fmt: skip
    assert page.json()["total"] == 3
    first = [a for a in worker.tick() if "Audit logging" in a.rule_name]
    send(client, key, batch, **{"Idempotency-Key": f"{mark}-1"})
    assert len(first) == 1
    assert [a for a in worker.tick() if "Audit logging" in a.rule_name] == []
