"""Hosted models need an approval, and a failure of one never opens a way around it."""

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.ai.controls import BlockedError, check_address
from app.api.deps import Services
from app.core.errors import AppError, BadRequestError
from tests.integration.test_assistant import API, Headers, Models, add, approval, policy, reply
from tests.integration.test_assistant import models as models

ASK = [{"role": "user", "content": "How many?"}]


@pytest.fixture(autouse=True)
def _empty_log(services: Services) -> None:
    services.pg.run("DELETE FROM ai_log")


def ask(services: Services, shared: Any = "question", purpose: str = "question to SQL") -> str:
    session = services.ai.bound("tests", purpose, shared, ["alert:1"])
    found: str = session.complete("Answer.", ASK)
    return found


def last(services: Services) -> dict[str, Any]:
    row = services.pg.one("SELECT * FROM ai_log ORDER BY id DESC LIMIT 1")
    assert row
    return dict(row)


def test_a_hosted_model_waits_for_an_approval(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, models: Models
) -> None:
    models.handlers["far.test"] = lambda _: reply("42")
    made = add(client, as_admin, "far", approve=False)
    policy(client, as_admin, share_alerts=True, share_events=True)
    with pytest.raises(AppError):
        ask(services)
    assert models.requests == []
    path = f"{API}/ai/providers/{made['id']}"
    body = approval(data_class="aggregates", purposes=["search"])
    assert client.post(f"{path}/approve", headers=as_analyst, json=body).status_code == 403
    late = {**body, "until": (datetime.now(UTC) + timedelta(days=900)).isoformat()}
    assert client.post(f"{path}/approve", headers=as_admin, json=late).status_code == 400
    trains = {**body, "terms": {"training": "yes"}}
    assert client.post(f"{path}/approve", headers=as_admin, json=trains).status_code == 400
    assert client.post(f"{path}/approve", headers=as_admin, json=body).status_code == 200
    assert ask(services) == "42"
    row = last(services)
    assert row["decision"].startswith("approved by admin@example.com until")
    assert row["evidence"] == ["alert:1"]
    assert row["prompt_version"]
    for shared, purpose in (("alerts", "question to SQL"), ("question", "case analysis")):
        with pytest.raises(AppError):
            ask(services, shared, purpose)
    assert len(models.requests) == 1, "more data and other purposes need their own approval"

    # Another model at the same address is another decision.
    changed = {
        "name": "far",
        "kind": "openai_compatible",
        "base_url": "https://far.test/v1",
        "model": "m2",
    }
    assert client.put(path, headers=as_admin, json=changed).json()["approved_by"] == ""
    services.pg.run("UPDATE ai_providers SET base_url = 'https://other.test/v1'")
    client.post(f"{path}/approve", headers=as_admin, json=body)
    services.pg.run("UPDATE ai_providers SET base_url = 'https://far.test/v1'")
    services.ai.changed()
    found = client.get(f"{API}/ai/providers", headers=as_admin).json()
    assert [p["approved_by"] for p in found] == [""], "also when version 0.5 changed the address"
    with pytest.raises(AppError):
        ask(services)
    client.post(f"{path}/approve", headers=as_admin, json=body)
    services.pg.run("UPDATE ai_provider_rules SET approved_until = now() - interval '1 minute'")
    services.ai.changed()
    with pytest.raises(AppError):
        ask(services)
    assert len(models.requests) == 1


def test_a_revoked_approval_stops_the_second_attempt(
    client: TestClient, as_admin: Headers, services: Services, models: Models
) -> None:
    made = add(client, as_admin, "far", retries=2)

    def fail(_: httpx.Request) -> httpx.Response:
        services.ai.revoke(made["id"])
        return httpx.Response(503)

    models.handlers["far.test"] = fail
    with pytest.raises(AppError):
        ask(services)
    assert len(models.requests) == 1
    assert last(services)["failure"] == "approval"


def test_the_fallback_follows_the_same_rules(
    client: TestClient, as_admin: Headers, services: Services, models: Models
) -> None:
    """The first model fails. The second may not see alerts, so the third one answers."""
    models.handlers |= {"one.test": lambda _: httpx.Response(500), "two.test": lambda _: reply("two"),
                        "three.test": lambda _: reply("three")}  # fmt: skip
    add(client, as_admin, "one", priority=1)
    second = add(client, as_admin, "two", priority=2, approve=False)
    client.post(f"{API}/ai/providers/{second['id']}/approve", headers=as_admin,
                json=approval(data_class="question"))  # fmt: skip
    add(client, as_admin, "three", priority=3)
    policy(client, as_admin, share_alerts=True)
    assert ask(services, "alerts") == "three"
    assert [r.url.host for r in models.requests] == ["one.test", "three.test"]


@pytest.mark.parametrize(
    ("answer", "category"),
    [
        (httpx.Response(302, headers={"location": "https://other.test/"}), "address"),
        (httpx.Response(429, headers={"retry-after": "120"}), "limited"),
        (httpx.Response(401), "refused"),
        (httpx.Response(200, text="<html>"), "malformed"),
        (httpx.Response(200, json={"choices": []}), "malformed"),
        (
            httpx.Response(
                200, json={"model": "m1-2099", "choices": [{"message": {"content": "x"}}]}
            ),
            "revision",
        ),
    ],
)
def test_failures_are_named(
    client: TestClient, as_admin: Headers, services: Services, models: Models,
    answer: httpx.Response, category: str,
) -> None:  # fmt: skip
    models.handlers["far.test"] = lambda _: answer
    add(client, as_admin, "far", retries=1, revision="m1-2026")
    with pytest.raises(AppError):
        ask(services)
    assert last(services)["failure"] == category
    assert {r.url.host for r in models.requests} == {"far.test"}
    before = len(models.requests)
    if category == "limited":
        assert before == 1, "two minutes are too long to wait for"
        with pytest.raises(AppError, match="pause"):
            ask(services)
        assert len(models.requests) == before, "the wish of the provider is respected"


def test_limits_of_cost_rate_size_and_usage(
    client: TestClient, as_admin: Headers, services: Services, models: Models
) -> None:
    models.handlers["far.test"] = lambda _: httpx.Response(
        200, json={"choices": [{"message": {"content": "An answer"}}]}
    )
    made = add(client, as_admin, "far", price_in=10, price_out=30, max_tokens=1000)
    ask(services)
    row = last(services)
    assert row["usage_known"] is False
    assert row["cost"] > 0, "a provider that does not report its usage is estimated"
    path, body = f"{API}/ai/providers/{made['id']}", {k: v for k, v in made.items() if k in (
        "name", "kind", "base_url", "model", "price_in", "price_out", "max_tokens")}  # fmt: skip
    for limit, category in (({"budget_month": "0.01"}, "budget"), ({"requests_per_minute": 1}, "rate"),
                            ({"context_tokens": 50}, "too_large")):  # fmt: skip
        assert client.put(path, headers=as_admin, json={**body, **limit}).status_code == 200
        with pytest.raises(BlockedError):
            ask(services)
        assert last(services)["failure"] == category
        assert last(services)["duration_ms"] == 0
    assert len(models.requests) == 1
    usage = client.get(f"{API}/ai/usage", headers=as_admin).json()["providers"][0]
    assert (usage["blocked"], usage["estimated"]) == (3, 1)


def test_requests_at_once(
    client: TestClient, as_admin: Headers, services: Services, models: Models
) -> None:
    inside, release = threading.Event(), threading.Event()

    def slow(_: httpx.Request) -> httpx.Response:
        inside.set()
        release.wait(10)
        return reply("done")

    models.handlers["far.test"] = slow
    add(client, as_admin, "far", concurrency=1)
    services.ai._places.wait = 0.1
    first = threading.Thread(target=ask, args=(services,))
    first.start()
    assert inside.wait(5)
    with pytest.raises(BlockedError, match="busy"):
        ask(services)
    release.set()
    first.join()
    assert ask(services) == "done"


def test_what_the_record_keeps(
    client: TestClient, as_admin: Headers, services: Services, models: Models
) -> None:
    models.handlers["near.test"] = lambda _: reply("secret answer")
    add(client, as_admin, "near", is_local=True)
    policy(client, as_admin)
    ask(services)
    assert "SHA-256" in last(services)["request"], "local requests hold real names"
    policy(client, as_admin, keep_texts="always")
    ask(services)
    assert "How many?" in last(services)["request"]


def test_a_local_model_has_no_public_address() -> None:
    check_address("http://10.0.0.5:11434/v1", is_local=True)
    check_address("https://models.example/v1", is_local=False)
    with pytest.raises(BadRequestError, match="public"):
        check_address("https://8.8.8.8/v1", is_local=True)
    with pytest.raises(BadRequestError, match="https"):
        check_address("http://models.example/v1", is_local=False)
