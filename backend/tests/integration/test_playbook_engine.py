"""Playbooks that do several things at once, repeat, call each other, wait for a window and start by themselves."""

import hashlib
import hmac
import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.core.errors import NotFoundError
from app.siem.playbook_library import load
from app.siem.playbooks import Playbook, Run
from tests.integration.test_compliance import API, Headers, person

NOTE = {"type": "note", "title": "Note", "text": "{user}"}


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    services.playbooks._clock = lambda: datetime.now(UTC)
    for table in ("playbook_runs", "config_records", "config_history", "case_tasks", "cases"):
        services.pg.run(f"DELETE FROM {table}")


@pytest.fixture(scope="module")
def second(client: TestClient, as_admin: Headers) -> Headers:
    return person(client, as_admin, "admin")[1]


def use(
    services: Services, steps: dict[str, Any], start: str = "a", name: str = "", **more: Any
) -> Any:
    made = services.playbooks.save(
        name or f"P {uuid4().hex[:6]}",
        Playbook(start=start, steps=steps, **more),
        "writer@example.com",
    )
    return services.playbooks.publish(made.id, made.version, "approver@example.com")


def begin(services: Services, playbook: Any, **values: str) -> Run:
    run = services.playbooks.start(
        playbook, "analyst@example.com", values={"user": "alice", **values}
    )
    assert run
    return run


def steps(services: Services, run: Run) -> list[tuple[str, str]]:
    return [(s["step"], s["outcome"]) for s in services.playbooks.detail(run.id)["steps"]]


def inside(services: Services, run: Run) -> dict[str, dict[str, Any]]:
    return {i["branch"]: i for i in services.playbooks.detail(run.id)["inside"]}


ASK = {"type": "question", "title": "Ask", "text": "Well?", "answers": {"yes": "", "no": ""}}


def test_two_ways_at_once_and_everything_has_to_be_over(services: Services) -> None:
    p = services.playbooks
    run = begin(services, use(services, {
        "a": {"type": "parallel", "title": "Both", "branches": {"one": "ask", "two": "note"}, "next": "after"},
        "ask": ASK, "note": NOTE, "after": {"type": "branch", "title": "b", "cases": [{"field": "answer.ask", "op": "is", "value": "yes", "next": "end"}]}, "end": NOTE}))  # fmt: skip
    parts = inside(services, run)
    assert (run.status, parts["one"]["status"], parts["two"]["status"]) == (
        "waiting",
        "waiting",
        "done",
    )
    assert p.runs() == [run]  # the parts are not runs of their own in the list
    p.answer(parts["one"]["id"], "ask", "yes", "x@example.com", is_approver=False)
    done = p.get(run.id)
    assert (done.status, done.context["answer.ask"]) == ("done", "yes")
    assert steps(services, run) == [
        ("a", "waiting"),
        ("a", "done"),
        ("after", "decided"),
        ("end", "done"),
    ]


def test_the_first_one_ends_the_others(services: Services) -> None:
    run = begin(services, use(services, {
        "a": {"type": "parallel", "title": "First", "branches": {"one": "ask", "two": "note"}, "join": "any"}, "ask": ASK, "note": NOTE}))  # fmt: skip
    assert services.playbooks.get(run.id).status == "done"
    assert inside(services, run)["one"]["status"] == "stopped"


def test_a_part_that_fails_and_a_time_that_is_over(services: Services) -> None:
    p = services.playbooks
    graph = {
        "a": {
            "type": "parallel",
            "title": "Both",
            "branches": {"one": "ask", "two": "note"},
            "timeout_minutes": 30,
            "on_failure": "by_hand",
        },
        "ask": ASK,
        "note": NOTE,
        "by_hand": NOTE,
    }
    run = begin(services, use(services, graph))
    p._clock = lambda: datetime.now(UTC) + timedelta(minutes=31)
    p.tick()
    assert p.get(run.id).status == "done"
    assert steps(services, run)[-1] == ("by_hand", "done")
    assert inside(services, run)["one"]["status"] == "stopped"
    del graph["a"]["on_failure"], graph["by_hand"]  # type: ignore[attr-defined]
    p._clock = lambda: datetime.now(UTC)
    other = begin(services, use(services, graph))
    p._clock = lambda: datetime.now(UTC) + timedelta(minutes=31)
    p.tick()
    assert (p.get(other.id).status, p.get(other.id).result) == ("failed", "Both: the time is over")


def test_a_loop_ends_with_its_condition_or_its_number(services: Services) -> None:
    p = services.playbooks
    graph = {
        "a": {
            "type": "loop",
            "title": "Again",
            "body": "ask",
            "times": 3,
            "pause_minutes": 10,
            "until": {"field": "answer.ask", "op": "is", "value": "yes"},
            "next": "end",
        },
        "ask": ASK,
        "end": NOTE,
    }
    playbook = use(services, graph)
    run = begin(services, playbook)
    now = datetime.now(UTC)
    for round_, answer in enumerate(("no", "yes"), 1):
        part = inside(services, run)[f"round_{round_}"]
        p.answer(part["id"], "ask", answer, "x@example.com", is_approver=False)
        if answer == "no":
            p.tick()
            assert len(inside(services, run)) == 1  # the pause is not over
            p._clock = lambda: now + timedelta(minutes=11)
            p.tick()
    assert p.get(run.id).status == "done"
    assert len(inside(services, run)) == 2
    p._clock = lambda: datetime.now(UTC)
    never = begin(services, playbook)
    for round_ in range(1, 4):
        p.answer(
            inside(services, never)[f"round_{round_}"]["id"],
            "ask",
            "no",
            "x@example.com",
            is_approver=False,
        )
        p._clock = lambda r=round_: now + timedelta(minutes=11 * r + 1)  # type: ignore[misc]
        p.tick()
    assert p.get(never.id).status == "done"
    assert len(inside(services, never)) == 3


def test_a_playbook_calls_another_and_never_itself(services: Services) -> None:
    p = services.playbooks
    use(services, {"a": ASK}, name="Inner")
    run = begin(
        services,
        use(
            services,
            {
                "a": {"type": "subflow", "title": "Call", "playbook": "Inner", "next": "end"},
                "end": NOTE,
            },
        ),
    )
    part = inside(services, run)["playbook"]
    assert (part["name"], part["status"]) == ("Inner", "waiting")
    p.answer(part["id"], "a", "yes", "x@example.com", is_approver=False)
    assert p.get(run.id).status == "done"
    missing = begin(
        services, use(services, {"a": {"type": "subflow", "title": "Call", "playbook": "Nowhere"}})
    )
    assert (missing.status, "is not in use" in missing.result) == ("failed", True)
    itself = use(
        services, {"a": {"type": "subflow", "title": "Call", "playbook": "Mirror"}}, name="Mirror"
    )
    found = begin(services, itself)
    assert found.status == "failed" or p.get(found.id).status == "failed"
    assert (
        services.pg.one("SELECT count(*) AS n FROM playbook_runs WHERE name = 'Mirror'")["n"] <= 2
    )  # type: ignore[index]


def test_a_restart_in_between_does_nothing_twice(services: Services) -> None:
    """The parts finished, and the process ended before the run around them went on."""
    p = services.playbooks
    run = begin(
        services,
        use(
            services,
            {
                "a": {
                    "type": "parallel",
                    "title": "B",
                    "branches": {"one": "ask", "two": "note"},
                    "next": "end",
                },
                "ask": ASK,
                "note": NOTE,
                "end": NOTE,
            },
        ),
    )
    part = inside(services, run)["one"]["id"]
    services.pg.run(
        "UPDATE playbook_runs SET status = 'done', finished_at = now() WHERE id = %s", [part]
    )
    p.tick()
    p.tick()
    assert p.get(run.id).status == "done"
    assert steps(services, run).count(("end", "done")) == 1


def test_stopping_takes_back_what_the_parts_did(services: Services) -> None:
    lock = {
        "type": "action",
        "title": "Lock",
        "action": "lock_user",
        "target": "{user}",
        "undo_on_stop": True,
    }
    run = begin(
        services,
        use(
            services,
            {
                "a": {"type": "parallel", "title": "B", "branches": {"one": "lock", "two": "ask"}},
                "lock": lock,
                "ask": ASK,
            },
        ),
    )
    for action in services.response.recent() if hasattr(services.response, "recent") else []:
        assert action.mode == "simulation"
    services.playbooks.tick()
    stopped = services.playbooks.stop(run.id, "x@example.com", compensate=True)
    assert stopped.status == "compensated", stopped.result
    assert "1 actions were asked to be undone" in stopped.result
    assert {i["status"] for i in inside(services, run).values()} <= {"done", "stopped"}


def test_a_window_waits_and_an_emergency_does_not(services: Services) -> None:
    p = services.playbooks
    hour = datetime.now(UTC).hour
    window = {
        "type": "window",
        "title": "W",
        "opens": (hour + 2) % 24,
        "closes": (hour + 3) % 24 or 24,
        "unless": {"field": "urgent", "op": "is", "value": "yes"},
        "next": "end",
    }
    playbook = use(services, {"a": window, "end": NOTE})
    assert begin(services, playbook, urgent="yes").status == "done"
    run = begin(services, playbook)
    assert run.status == "waiting"
    p._clock = lambda: datetime.now(UTC) + timedelta(hours=2, minutes=1)
    p.tick()
    assert p.get(run.id).status == "done"


def test_a_check_looks_into_the_logs(
    services: Services, client: TestClient, as_admin: Headers
) -> None:
    source = client.post(
        f"{API}/sources",
        headers=as_admin,
        json={"name": f"Check {uuid4().hex[:5]}", "parser": "json", "transport": "http"},
    ).json()
    check = {
        "a": {
            "type": "check",
            "title": "C",
            "query": "user:{user} host:seen-1",
            "minutes": 60,
            "after": False,
            "found": "yes",
            "next": "no",
        },
        "yes": NOTE,
        "no": NOTE,
    }
    playbook = use(services, check)
    assert steps(services, begin(services, playbook))[-1][0] == "no"
    line = json.dumps(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "host": "seen-1",
            "user": "alice",
            "message": "x",
        }
    )
    assert client.post(
        f"{API}/logs", headers={"Authorization": f"Bearer {source['key']}"}, content=line
    ).status_code in (200, 202)
    assert steps(services, begin(services, playbook))[-1][0] == "yes"
    # A value with the words of the search language stays one value.
    assert steps(services, begin(services, playbook, user="nobody,alice"))[-1][0] == "no"


def test_it_ends_after_its_hours(services: Services) -> None:
    p = services.playbooks
    run = begin(services, use(services, {"a": ASK}, max_hours=2))
    p._clock = lambda: datetime.now(UTC) + timedelta(hours=3)
    p.tick()
    assert (p.get(run.id).status, p.get(run.id).result) == (
        "failed",
        "It took longer than 2 hours.",
    )


def test_without_its_evidence_it_does_not_start(
    client: TestClient, services: Services, as_analyst: Headers
) -> None:
    playbook = use(services, {"a": NOTE}, evidence=["host"])
    refused = client.post(
        f"{API}/playbooks/{playbook.id}/start", headers=as_analyst, json={"values": {"user": "x"}}
    )
    assert refused.status_code == 400
    assert "needs a value for host" in refused.json()["error"]["message"]


def test_cases_and_timetables_start_it_once(
    services: Services, client: TestClient, as_analyst: Headers
) -> None:
    p = services.playbooks
    use(
        services,
        {"a": NOTE},
        name="Cases",
        trigger={
            "cases_from": "high",
            "exclude": [{"field": "title", "op": "contains", "value": "exercise"}],
        },
    )
    for title, severity in (("Real", "critical"), ("An exercise", "critical"), ("Small", "low")):
        client.post(f"{API}/cases", headers=as_analyst, json={"title": title, "severity": severity})
    assert (p.on_time(), p.on_time()) == (1, 0)
    assert p.runs()[0].context["title"] == "Real"
    use(services, {"a": NOTE}, name="Hourly", trigger={"timetable": {"every": "hour"}})
    later = datetime.now(UTC) + timedelta(hours=1)
    p._clock = lambda: later
    assert (p.on_time(), p.on_time()) == (1, 0)
    p.switch("x@example.com", paused=True)
    p._clock = lambda: later + timedelta(hours=1)
    assert p.on_time() == 0


def test_an_outside_system_starts_it_with_a_signature(
    client: TestClient, services: Services, second: Headers, as_analyst: Headers
) -> None:
    playbook = use(services, {"a": NOTE}, trigger={"webhook": ["user"]})
    path = f"{API}/playbooks/{playbook.id}/webhook"
    assert client.get(path, headers=as_analyst).status_code == 403
    how = client.get(path, headers=second).json()

    def send(body: bytes, key: str = how["key"], at: int = 0, **changes: str) -> int:
        stamp = str(int(time.time()) + at)
        sign = hmac.new(key.encode(), f"{stamp}.".encode() + body, hashlib.sha256).hexdigest()
        headers = {"X-OriSOC-Timestamp": stamp, "X-OriSOC-Signature": sign, **changes}
        answer = client.post(
            f"{API}/hooks/playbooks/default/{playbook.id}", content=body, headers=headers
        )
        return answer.status_code if answer.status_code != 202 else 200 + answer.json()["started"]

    assert send(b'{"user": "omar"}') == 201
    assert send(b'{"user": "omar"}') == 200  # the same message again
    assert services.playbooks.runs()[0].context == {"user": "omar"}
    assert send(b'{"user": "x"}', key="0" * 64) == 404
    assert send(b'{"user": "x"}', at=-600) == 404
    assert send(b'{"role": "admin"}') == 400
    assert send(b"no json") == 400
    closed = use(services, {"a": NOTE})
    with pytest.raises(NotFoundError):
        services.playbooks.on_hook(closed.id, b"{}", "0", "x")


@pytest.mark.parametrize("name", load())
def test_every_ready_playbook_runs_as_a_simulation(
    client: TestClient, services: Services, as_analyst: Headers, second: Headers, name: str
) -> None:
    """Taken, approved and run in the real engine: to its end, or to a question for a person."""
    made = client.post(f"{API}/playbooks/library/{name}", headers=as_analyst)
    assert made.status_code == 201, made.text
    path = f"{API}/playbooks/{made.json()['id']}"
    assert (
        client.post(f"{path}/start", headers=as_analyst, json={"values": {}}).status_code == 409
    )  # a draft
    assert (
        client.post(f"{path}/publish", headers=as_analyst, json={"version": 1}).status_code == 403
    )
    assert client.post(f"{path}/publish", headers=second, json={"version": 1}).status_code == 200
    example = load()[name].examples[0]
    case = client.post(
        f"{API}/cases", headers=as_analyst, json={"title": "Exercise", "severity": "medium"}
    ).json()
    run = client.post(
        f"{path}/start", headers=as_analyst, json={"values": example.context, "case_id": case["id"]}
    )
    assert run.status_code == 201, run.text
    p = services.playbooks
    hours, asked = 0, 0
    for _ in range(120):
        p.tick()
        waiting = services.pg.all(
            "SELECT id, step, definition FROM playbook_runs WHERE status = 'waiting'"
        )
        if p.get(run.json()["id"]).status not in ("running", "waiting"):
            break
        for row in waiting:
            step = row["definition"]["steps"][row["step"]]
            if step["type"] == "question" and row["step"] in example.answers:
                p.answer(
                    row["id"],
                    row["step"],
                    example.answers[row["step"]],
                    "lead@example.com",
                    is_approver=True,
                )
                asked += 1
        hours += 2
        p._clock = lambda h=hours: datetime.now(UTC) + timedelta(hours=h)  # type: ignore[misc]
    done = p.get(run.json()["id"])
    assert done.status in ("done", "failed"), (done.step, done.status)
    if done.status == "failed":
        assert "took longer" in done.result, done.result
    modes = {
        r["mode"]
        for r in services.pg.all(
            "SELECT mode FROM response_actions WHERE case_id = %s AND kind <> 'escalate_case'",
            [case["id"]],
        )
    }
    assert modes <= {"simulation"}
    assert services.response.verify().is_intact


def test_the_way_back_to_the_version_before(services: Services) -> None:
    """0.6 refuses words that it does not know, so nothing with a new word is left in use."""
    from app.cli.prepare_rollback import NEW_STEPS, prepare

    use(services, {"a": ASK}, name="Plain", owner="x@example.com", max_hours=4)
    new = use(
        services,
        {"a": {"type": "loop", "title": "L", "body": "b", "times": 2}, "b": ASK},
        name="New",
    )
    timed = use(services, {"a": NOTE}, name="Timed", trigger={"timetable": {"every": "day"}})
    runs = [begin(services, p) for p in (services.playbooks.store.named("Plain"), new)]
    seen = prepare(services.pg, really=False)
    assert {i["name"] for i in seen["taken out of use"]} == {"New", "Timed"}
    assert services.playbooks.store.get(new.id).status == "active"
    done = prepare(services.pg, really=True)
    assert done == seen
    assert len(done["runs stopped"]) == 2  # the loop and the part inside of it
    left = services.pg.all(
        "SELECT name, data FROM config_records WHERE kind = 'playbook' AND status <> 'deleted'"
    )
    assert [r["name"] for r in left] == ["Plain"]
    assert set(left[0]["data"]) == {"description", "trigger", "start", "steps"}
    assert set(left[0]["data"]["trigger"]) == {"rules", "min_severity", "open_case"}
    going = services.pg.all(
        "SELECT definition FROM playbook_runs WHERE status IN ('running', 'waiting')"
    )
    assert len(going) == 1
    assert not {s["type"] for r in going for s in r["definition"]["steps"].values()} & NEW_STEPS
    assert services.playbooks.get(runs[0].id).status == "waiting"
    assert services.playbooks.store.history(timed.id)[0].actor == "rollback"
