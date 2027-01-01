"""New sources step by step, and jobs that take longer."""

import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.onboarding import guess_format, state_of
from tests.integration.test_compliance import API, Headers

O = f"{API}/onboarding"  # noqa: E741


def sample(count: int = 4, hours: int = 0, **more: Any) -> str:
    at = datetime.now(UTC) - timedelta(minutes=3) + timedelta(hours=hours)
    return "\n".join(
        json.dumps(
            {
                "timestamp": (at + timedelta(seconds=n)).isoformat(),
                "host": "app-1",
                "user": "anna",
                "src_ip": "192.0.2.9",
                "message": "x",
                **more,
            }
        )
        for n in range(count)
    )


def settings(**more: Any) -> dict[str, Any]:
    return {"name": f"New {uuid4().hex[:6]}", "parser": "json", "transport": "http", **more}


def test_four_ways_to_have_no_value() -> None:
    assert [state_of("user", v, {}) for v in ("anna", "", "-", "N/A", "j***", "[REDACTED]")] == [
        "filled",
        "missing",
        "unknown",
        "unknown",
        "redacted",
        "redacted",
    ]
    assert [
        state_of("src_ip", "", raw)
        for raw in (
            {},
            {"src_ip": "10.0.0.999"},
            {"client.src_addr": "-"},
            {"src_ip": "***.***.1.1"},
        )
    ] == ["missing", "invalid", "unknown", "redacted"]


def test_formats_are_named() -> None:
    lines = {
        "JSON": '{"a": 1}',
        "CEF": "<13>CEF:0|A|B|1|2|n|3|src=1.1.1.1",
        "syslog": "<34>Oct 11 22:14:15 host su: x",
        "key=value": "a=1 b=2 c=3 d=4",
        "XML": "<Event><A/></Event>",
        "CSV": "a,b,c,d,e,f",
        "text": "hello",
    }
    assert {k: guess_format(v) for k, v in lines.items()} == {k: k for k in lines}


def test_a_source_from_its_sample_to_its_way_back(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    body = settings()
    seen = client.post(
        f"{O}/check",
        headers=as_analyst,
        json={"text": sample(), "parser": "json", "expected": ["timestamp", "host", "user"]},
    ).json()
    assert (seen["records"], seen["read"], seen["is_ready"], seen["formats"]) == (
        4,
        4,
        True,
        {"JSON": 4},
    )
    assert seen["fields"]["user"] == {"filled": 4}
    assert seen["fields"]["domain"] == {"missing": 4}
    assert client.post(O, headers=as_analyst, json={"settings": body}).status_code == 403
    made = client.post(O, headers=as_admin, json={"settings": body}).json()
    path = f"{O}/{made['id']}"
    assert client.post(f"{path}/promote", headers=as_admin, json={}).status_code == 409
    # The time zone of the source is another one, and the user is missing in the sample.
    future = sample(hours=6, user="-")
    bad = client.post(
        f"{path}/check",
        headers=as_admin,
        json={"text": future, "parser": "json", "expected": ["user"]},
    ).json()
    assert not bad["data"]["result"]["is_ready"]
    assert "come from the future" in " ".join(bad["data"]["result"]["problems"])
    assert "user is filled in 0 of 4 records (4 unknown)" in " ".join(
        bad["data"]["result"]["problems"]
    )
    assert client.post(f"{path}/promote", headers=as_admin, json={}).status_code == 409
    good = client.post(
        f"{path}/check", headers=as_admin, json={"text": sample(), "parser": "json"}
    ).json()
    assert "192.0.2.9" not in json.dumps(good)  # nothing of the sample stays
    assert good["data"]["sample_sha256"]
    used = client.post(f"{path}/promote", headers=as_admin, json={}).json()
    assert used["record"]["status"] == "in_use"
    assert used["key"]
    assert client.post(
        f"{API}/logs", headers={"Authorization": f"Bearer {used['key']}"}, content=sample(3)
    ).status_code in (200, 202)
    watched = client.get(path, headers=as_analyst).json()
    assert (watched["events"], watched["unread"]) == (3, 0)
    back = client.post(
        f"{path}/roll-back", headers=as_admin, json={"why": "The wrong system was connected"}
    )
    assert back.json()["status"] == "taken_back"
    assert not next(s for s in services.sources.all() if s.name == body["name"]).is_enabled
    assert (
        client.post(
            f"{API}/logs", headers={"Authorization": f"Bearer {used['key']}"}, content=sample(1)
        ).status_code
        == 401
    )
    assert [h["change"] for h in client.get(f"{path}/history", headers=as_admin).json()][:2] == [
        "rolled back",
        "promoted",
    ]


def test_a_source_that_is_there_gets_its_settings_back(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    body = settings(retention_days=77)
    source = client.post(f"{API}/sources", headers=as_admin, json=body).json()["source"]
    made = client.post(
        O,
        headers=as_admin,
        json={
            "settings": body | {"retention_days": 20, "parser": "auto"},
            "source_id": source["id"],
        },
    ).json()
    client.post(
        f"{O}/{made['id']}/check",
        headers=as_admin,
        json={"text": "nothing that anybody can read", "parser": "json"},
    )
    assert (
        client.post(
            f"{O}/{made['id']}/promote", headers=as_admin, json={"accepted": "short"}
        ).status_code
        == 409
    )
    done = client.post(
        f"{O}/{made['id']}/promote",
        headers=as_admin,
        json={"accepted": "The vendor sends a new version tomorrow."},
    )
    assert done.json()["record"]["data"]["accepted"].startswith("The vendor")
    assert services.sources.get(UUID(source["id"])).retention_days == 20
    client.post(f"{O}/{made['id']}/roll-back", headers=as_admin, json={"why": "It did not work"})
    found = services.sources.get(UUID(source["id"]))
    assert (found.retention_days, found.parser, found.is_enabled) == (77, "json", True)


def test_a_long_search_with_a_key_and_a_stop(
    client: TestClient, as_analyst: Headers, as_admin: Headers
) -> None:
    now = datetime.now(UTC)
    body = {
        "query": "host:app-1",
        "start": (now - timedelta(days=3)).isoformat(),
        "end": (now + timedelta(minutes=5)).isoformat(),
    }
    key = {"Idempotency-Key": uuid4().hex}
    first = client.post(f"{API}/jobs", headers=as_analyst | key, json=body)
    again = client.post(f"{API}/jobs", headers=as_analyst | key, json=body)
    assert (first.status_code, again.json()["id"]) == (202, first.json()["id"])
    path = first.headers["location"]
    for _ in range(100):
        job = client.get(path, headers=as_analyst).json()
        if job["status"] not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert (job["status"], job["progress"]) == ("done", 100)
    assert job["result"]["events"] >= 3
    assert client.get(path, headers=as_admin).status_code == 404  # a job of somebody else
    assert client.post(f"{path}/cancel", headers=as_analyst).status_code == 409
    long = client.post(
        f"{API}/jobs",
        headers=as_analyst,
        json=body | {"start": (now - timedelta(days=1000)).isoformat()},
    ).json()
    stopped = client.post(f"{API}/jobs/{long['id']}/cancel", headers=as_analyst)
    assert stopped.status_code in (200, 409)
    for _ in range(200):
        state = client.get(f"{API}/jobs/{long['id']}", headers=as_analyst).json()["status"]
        if state not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert state == "cancelled"
