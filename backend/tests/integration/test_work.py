"""Playbooks that branch, wait and stop, tasks and handovers, service desks and questions to
computers. The outside systems are HTTP servers that this test plays."""

import json
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.deps import Services
from app.core.errors import BadRequestError
from app.siem.casework import Roster, on_duty
from app.siem.detector import Worker
from app.siem.endpoints import statement
from app.siem.playbooks import Playbook
from tests.integration.conftest import PASSWORD, _headers

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("playbook_runs", "config_records", "config_history", "ticket_links", "case_tasks", "handovers",
                  "endpoint_questions", "cases"):  # fmt: skip
        services.pg.run(f"DELETE FROM {table}")


@pytest.fixture(scope="module")
def second(client: TestClient, as_admin: Headers) -> Headers:
    email = f"second-{uuid4().hex[:6]}@example.com"
    client.post(f"{API}/users", headers=as_admin, json={
        "email": email, "display_name": "Second", "role": "admin", "password": PASSWORD})  # fmt: skip
    return _headers(client, email)


STEPS: dict[str, Any] = {
    "how_bad": {"type": "branch", "title": "How bad is it?", "next": "note",
                "cases": [{"field": "severity", "op": "at_least", "value": "high", "next": "lock"}]},
    "lock": {"type": "action", "title": "Lock the account", "action": "lock_user", "target": "{user}",
             "undo_on_stop": True, "next": "ask", "on_failure": "note"},
    "ask": {"type": "question", "title": "Was it the person?", "text": "Call {user}.", "needs_approver": False,
            "answers": {"yes": "note", "no": "block"}, "timeout_minutes": 60, "on_timeout": "block"},
    "block": {"type": "action", "title": "Block the address", "action": "block_ip", "target": "{src_ip}",
              "undo_on_stop": True, "next": "wait"},
    "wait": {"type": "wait", "title": "Give it time", "minutes": 30, "next": "other"},
    "other": {"type": "callback", "title": "The other team", "timeout_minutes": 60, "next": "note",
              "on_failure": "note"},
    "note": {"type": "note", "title": "Write it down", "text": "Done with {user}", "as_task": True},
}  # fmt: skip
VALUES = {"severity": "critical", "user": "alice", "src_ip": "203.0.113.50"}


def playbook(**changes: Any) -> dict[str, Any]:
    return {"start": "how_bad", "steps": STEPS, **changes}


def publish(client: TestClient, as_analyst: Headers, approver: Headers, **changes: Any) -> str:
    made = client.post(f"{API}/playbooks", headers=as_analyst, json={
        "name": f"Account {uuid4().hex[:6]}", "playbook": playbook(**changes)})  # fmt: skip
    assert made.status_code == 201, made.text
    used = client.post(
        f"{API}/playbooks/{made.json()['id']}/publish", headers=approver, json={"version": 1}
    )
    assert used.status_code == 200, used.text
    return str(made.json()["id"])


def start(client: TestClient, headers: Headers, playbook_id: str, **body: Any) -> dict[str, Any]:
    made = client.post(
        f"{API}/playbooks/{playbook_id}/start", headers=headers, json={"values": VALUES, **body}
    )
    assert made.status_code == 201, made.text
    found: dict[str, Any] = made.json()
    return found


def read(client: TestClient, headers: Headers, run: str) -> dict[str, Any]:
    found: dict[str, Any] = client.get(f"{API}/playbooks/runs/{run}", headers=headers).json()
    return found


@pytest.mark.parametrize(
    ("change", "words"),
    [({"start": "nothing"}, "first step"),
     ({"steps": {**STEPS, "lost": STEPS["note"]}}, "nothing leads"),
     ({"steps": {"how_bad": {**STEPS["how_bad"], "next": "how_bad", "cases": [
         {"field": "user", "op": "exists", "next": ""}]}}}, "without a pause"),
     ({"steps": {"how_bad": {**STEPS["lock"], "action": "wipe_disk", "next": "", "on_failure": ""}}}, "no action"),
     ({"steps": {"how_bad": {**STEPS["note"], "next": "gone"}}}, "does not exist")],
)  # fmt: skip
def test_a_playbook_has_to_be_whole(change: dict[str, Any], words: str) -> None:
    with pytest.raises(ValidationError, match=words):
        Playbook(**playbook(**change))


def test_a_run_from_start_to_end(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    case = client.post(f"{API}/cases", headers=as_analyst, json={"title": "Run"}).json()["id"]
    draft = client.post(
        f"{API}/playbooks", headers=as_admin, json={"name": "Mine", "playbook": playbook()}
    ).json()
    alone = client.post(
        f"{API}/playbooks/{draft['id']}/publish", headers=as_admin, json={"version": 1}
    )
    assert alone.status_code == 403, "nobody puts their own playbook into use"
    assert (
        client.post(f"{API}/playbooks/{draft['id']}/start", headers=as_admin, json={}).status_code
        == 409
    )

    run = start(client, as_analyst, publish(client, as_analyst, as_admin), case_id=case)
    assert (run["status"], run["step"]) == ("waiting", "ask")
    answer = f"{API}/playbooks/runs/{run['id']}/answer"
    assert (
        client.post(answer, headers=as_analyst, json={"step": "ask", "answer": "maybe"}).status_code
        == 400
    )
    assert (
        client.post(answer, headers=as_analyst, json={"step": "lock", "answer": "no"}).status_code
        == 409
    )
    moved = client.post(answer, headers=as_analyst, json={"step": "ask", "answer": "no"}).json()
    assert (moved["status"], moved["step"]) == ("waiting", "wait")
    assert (
        client.post(answer, headers=as_analyst, json={"step": "ask", "answer": "no"}).status_code
        == 409
    )

    # Time passes, and another process goes on.
    worker = Worker(services.settings, services.db, services.pg)
    assert worker.playbooks.tick() == 0
    services.pg.run("UPDATE playbook_runs SET wake_at = now() - interval '1 second'")
    assert worker.playbooks.tick() == 1
    found = read(client, as_admin, run["id"])
    assert found["run"]["step"] == "other"
    address = found["callback"].partition("/api/v1")[2]
    assert "callback" not in read(client, as_analyst, run["id"])
    wrong = address[:-4] + "0000"
    assert client.post(f"{API}{wrong}", json={"worked": True}).status_code == 404
    assert client.post(f"{API}{address}", json={"worked": True, "text": "ok"}).json() == {
        "accepted": True
    }
    again = client.post(f"{API}{address}", json={"worked": False}).json()
    assert again["accepted"] is False, "a report that comes twice changes nothing"

    found = read(client, as_admin, run["id"])
    assert found["run"]["status"] == "done"
    actions = [s for s in found["steps"] if s["outcome"] == "done" and s["action_id"]]
    assert len(actions) == 2
    assert all("Nothing was changed" in s["details"]["result"] for s in actions), "simulation"
    tasks = client.get(f"{API}/cases/{case}/tasks", headers=as_analyst).json()
    assert [t["title"] for t in tasks] == ["Done with alice"]


def test_a_live_action_still_waits_for_a_person(
    client: TestClient, as_admin: Headers, as_analyst: Headers, second: Headers, services: Services,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    monkeypatch.setattr(services.settings, "response_mode", "live")
    steps = {"how_bad": {**STEPS["block"], "adapter": "platform", "next": "", "on_failure": ""}}
    run = start(client, as_analyst, publish(client, as_analyst, as_admin, steps=steps))
    assert run["status"] == "waiting"
    assert "203.0.113.50" not in services.response.blocklist("ip")
    action = read(client, as_admin, run["id"])["steps"][-1]["action_id"]
    worker = Worker(services.settings, services.db, services.pg)
    assert worker.playbooks.tick() == 0, "nothing goes on before somebody decided"
    client.post(
        f"{API}/response/actions/{action}/decision", headers=as_admin, json={"approve": True}
    )
    assert "203.0.113.50" in services.response.blocklist("ip")
    assert worker.playbooks.tick() == 1
    assert read(client, as_admin, run["id"])["run"]["status"] == "done"
    assert (
        len(
            services.pg.all(
                "SELECT id FROM response_actions WHERE reason LIKE %s", [f"%{run['id']}%"]
            )
        )
        == 1
    )
    services.pg.run("DELETE FROM blocklist")


def test_stop_and_undo(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    run = start(client, as_analyst, publish(client, as_analyst, as_admin))
    stop = f"{API}/playbooks/runs/{run['id']}/stop"
    done = client.post(stop, headers=as_analyst, json={"compensate": True}).json()
    assert done["status"] == "compensated"
    rows = services.pg.all(
        "SELECT kind, status FROM response_actions ORDER BY requested_at DESC LIMIT 2"
    )
    assert [(r["kind"], r["status"]) for r in rows] == [
        ("unlock_user", "done"),
        ("lock_user", "rolled_back"),
    ]
    assert client.post(stop, headers=as_analyst, json={}).status_code == 409


def test_one_switch_stops_everything(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    playbook_id = publish(client, as_analyst, as_admin)
    run = start(client, as_analyst, playbook_id)
    switch = f"{API}/playbooks/switch"
    assert client.post(switch, headers=as_analyst, json={"paused": True}).status_code == 403
    assert client.post(switch, headers=as_admin, json={"paused": True}).status_code == 204
    assert (
        client.post(f"{API}/playbooks/{playbook_id}/start", headers=as_analyst, json={}).status_code
        == 409
    )
    services.pg.run("UPDATE playbook_runs SET wake_at = now() - interval '1 second'")
    Worker(services.settings, services.db, services.pg).playbooks.tick()
    assert read(client, as_admin, run["id"])["run"]["step"] == "ask"
    client.post(switch, headers=as_admin, json={"paused": False})
    Worker(services.settings, services.db, services.pg).playbooks.tick()
    assert read(client, as_admin, run["id"])["run"]["step"] == "wait", (
        "nobody answered, so the way for that"
    )


def test_an_alert_starts_it_once(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    publish(client, as_analyst, as_admin, trigger={"min_severity": "high", "open_case": True})
    client.post(f"{API}/datasets/soc-demo/load", headers=as_admin)
    worker = Worker(services.settings, services.db, services.pg)
    created = worker.tick()
    serious = [a for a in created if a.severity in ("high", "critical")]
    runs = services.playbooks.runs(limit=500)
    assert len(runs) == len(serious) > 0
    assert all(r.case_id for r in runs)
    assert worker.playbooks.on_alerts(created, {}) == 0


# --- tasks, duty, handover, many alerts ----------------------------------------------------------


def test_tasks_and_a_handover(client: TestClient, as_admin: Headers, as_analyst: Headers) -> None:
    case = client.post(f"{API}/cases", headers=as_analyst, json={
        "title": "Night shift", "assignee": "analyst@example.com"}).json()  # fmt: skip
    path = f"{API}/cases/{case['id']}/tasks"
    task = client.post(path, headers=as_analyst, json={
        "title": "Call the provider", "assignee": "analyst@example.com"}).json()  # fmt: skip
    body = {"to": "admin@example.com", "summary": "The provider has not answered yet"}
    made = client.post(f"{API}/duty/handovers", headers=as_analyst, json=body).json()
    assert [c["number"] for c in made["facts"]["cases"]] == [case["number"]]
    accept = f"{API}/duty/handovers/{made['id']}/accept"
    assert client.post(accept, headers=as_analyst).status_code == 403
    assert client.post(accept, headers=as_admin).json() == {"cases": 1, "tasks": 1}
    assert client.post(accept, headers=as_admin).status_code == 409
    done = client.patch(
        f"{path}/{task['id']}", headers=as_admin, json={"status": "done", "note": "They called"}
    )
    assert done.json()["assignee"] == "admin@example.com"


def test_who_is_on_duty() -> None:
    week = Roster(
        timezone="Asia/Dhaka",
        people=["a", "b", "c"],
        first_day=date(2027, 1, 3),
        weekdays=[6, 0, 1, 2, 3],
    )
    at = lambda day, hour: datetime(2027, 1, day, hour - 6, tzinfo=UTC)  # noqa: E731
    assert [on_duty(week, at(d, 12)) for d in (3, 4, 5, 6, 7)] == ["a", "b", "c", "a", "b"]
    assert on_duty(week, at(8, 12)) == "", "Friday"
    assert on_duty(week, at(10, 12)) == "c", "nobody is skipped over the weekend"
    assert on_duty(week, at(4, 7)) == "a", "the day begins at eight"
    week.swaps = {date(2027, 1, 4): "z"}
    assert on_duty(week, at(4, 12)) == "z"
    shifts = Roster(
        people=["a", "b", "c"], first_day=date(2027, 1, 3), begins="06:00", shift_hours=8
    )
    assert [on_duty(shifts, datetime(2027, 1, 3, h, tzinfo=UTC)) for h in (6, 14, 22)] == [
        "a",
        "b",
        "c",
    ]
    weekly = Roster(people=["a", "b"], first_day=date(2027, 1, 4), shift_hours=168)
    assert on_duty(weekly, datetime(2027, 1, 12, 12, tzinfo=UTC)) == "b"


def test_many_alerts_at_once(client: TestClient, as_analyst: Headers, services: Services) -> None:
    ids = [str(a.id) for a in services.alerts.page(page_size=3, status=["new"]).alerts]
    assert ids
    body = {"ids": [*ids, str(uuid4())], "change": {"status": "false_positive"}}
    assert client.post(f"{API}/alerts/bulk", headers=as_analyst, json=body).status_code == 400
    body["change"] = {"status": "false_positive", "note": "A planned test"}
    done = client.post(f"{API}/alerts/bulk", headers=as_analyst, json=body).json()
    assert done["changed"] == len(ids)
    assert len(done["problems"]) == 1


# --- service desks -------------------------------------------------------------------------------


class FakeJira:
    """Keeps tickets as Jira does, for what OriSOC uses of it."""

    def __init__(self) -> None:
        self.issues: dict[str, dict[str, Any]] = {}
        self.before: Callable[[httpx.Request], httpx.Response | None] = lambda _: None

    def __call__(self, r: httpx.Request) -> httpx.Response:
        if r.headers.get("authorization") != "Bearer desk-token":
            return httpx.Response(401)
        if (early := self.before(r)) is not None:
            return early
        parts = r.url.path.removeprefix("/rest/api/2/issue").strip("/").split("/")
        body = json.loads(r.content) if r.content else {}
        if r.method == "POST" and parts == [""]:
            key = f"SEC-{len(self.issues) + 1}"
            self.issues[key] = {"fields": {**body["fields"], "status": {
                "name": "To Do", "statusCategory": {"key": "new"}}, "assignee": None}, "comments": []}  # fmt: skip
            return httpx.Response(201, json={"id": "1", "key": key, "self": "x"})
        issue = self.issues[parts[0]]
        if parts[1:] == ["comment"]:
            if r.method == "POST":
                issue["comments"].append({"id": str(len(issue["comments"]) + 1), "body": body["body"],
                                          "author": {"displayName": "OriSOC"}})  # fmt: skip
                return httpx.Response(201, json=issue["comments"][-1])
            return httpx.Response(200, json={"comments": issue["comments"]})
        return httpx.Response(200, json={"key": parts[0], "fields": issue["fields"]})


@pytest.fixture
def jira(client: TestClient, as_admin: Headers, services: Services) -> Iterator[FakeJira]:
    fake = FakeJira()
    services.desks._transport = httpx.MockTransport(fake)
    client.put(f"{API}/credentials/desk", headers=as_admin, json={"value": "desk-token"})
    made = client.post(f"{API}/desks", headers=as_admin, json={
        "name": "Desk", "kind": "jira", "address": "https://jira.example", "credential": "desk",
        "project": "SEC", "is_enabled": True})  # fmt: skip
    assert made.status_code == 201, made.text
    yield fake
    services.desks._transport = None


def soon(services: Services) -> None:
    services.pg.run("UPDATE ticket_links SET next_try = now()")
    services.desks.sync()


def test_a_ticket_and_its_case(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, jira: FakeJira
) -> None:
    case = client.post(
        f"{API}/cases", headers=as_analyst, json={"title": "Alice was robbed"}
    ).json()
    path = f"{API}/cases/{case['id']}"
    assert (
        client.post(f"{path}/tickets", headers=as_analyst, json={"desk": "Desk"}).status_code == 201
    )
    assert (
        client.post(f"{path}/tickets", headers=as_analyst, json={"desk": "Desk"}).status_code == 409
    )
    client.patch(path, headers=as_analyst, json={"note": "Internal suspicion"})
    client.patch(
        path, headers=as_analyst, json={"note": "Please replace the laptop", "for_desk": True}
    )
    soon(services)
    soon(services)
    issue = jira.issues["SEC-1"]
    assert len(jira.issues) == 1
    assert "Alice" not in json.dumps(issue["fields"]), (
        "the title stays here unless somebody allows it"
    )
    assert [c["body"].splitlines()[0] for c in issue["comments"]] == ["Please replace the laptop"]

    issue["comments"].append(
        {"id": "9", "body": "It is on its way", "author": {"displayName": "Desk"}}
    )
    issue["fields"]["status"] = {"name": "Done", "statusCategory": {"key": "done"}}
    soon(services)
    soon(services)
    text = client.get(path, headers=as_analyst).text
    assert text.count("It is on its way") == 1
    assert text.count("Please replace the laptop") == 1, "our own comment does not come back"
    link = client.get(f"{path}/tickets", headers=as_analyst).json()[0]
    assert link["status"] == "conflict"
    assert client.get(path, headers=as_analyst).json()["case"]["status"] != "closed"
    settle = f"{API}/tickets/{link['id']}/settle"
    assert client.post(settle, headers=as_analyst, json={"seen": True}).status_code == 204
    soon(services)
    assert client.get(f"{path}/tickets", headers=as_analyst).json()[0]["status"] == "linked", (
        "told once"
    )


def test_a_ticket_in_doubt_is_not_made_twice(
    client: TestClient, as_analyst: Headers, services: Services, jira: FakeJira
) -> None:
    case = client.post(f"{API}/cases", headers=as_analyst, json={"title": "Doubt"}).json()["id"]
    client.post(f"{API}/cases/{case}/tickets", headers=as_analyst, json={"desk": "Desk"})

    def late(r: httpx.Request) -> httpx.Response | None:
        raise httpx.ReadTimeout("late", request=r)

    jira.before = late
    soon(services)
    jira.before = lambda _: None
    soon(services)
    link = client.get(f"{API}/cases/{case}/tickets", headers=as_analyst).json()[0]
    assert link["status"] == "unsure"
    assert jira.issues == {}
    client.post(f"{API}/tickets/{link['id']}/settle", headers=as_analyst, json={})
    soon(services)
    assert list(jira.issues) == ["SEC-1"]


def test_a_desk_that_is_busy_or_refuses(
    client: TestClient, as_analyst: Headers, services: Services, jira: FakeJira
) -> None:
    case = client.post(f"{API}/cases", headers=as_analyst, json={"title": "Busy"}).json()["id"]
    client.post(f"{API}/cases/{case}/tickets", headers=as_analyst, json={"desk": "Desk"})
    jira.before = lambda _: httpx.Response(429, headers={"retry-after": "900"})
    soon(services)
    row = services.pg.one(
        "SELECT next_try > now() + interval '14 minutes' AS waits, status FROM ticket_links"
    )
    assert row == {"waits": True, "status": "new"}
    jira.before = lambda _: httpx.Response(302, headers={"location": "https://evil.example"})
    for _ in range(9):
        soon(services)
    assert (
        client.get(f"{API}/cases/{case}/tickets", headers=as_analyst).json()[0]["status"]
        == "failed"
    )


def test_servicenow(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    sent: list[httpx.Request] = []

    def answer(r: httpx.Request) -> httpx.Response:
        sent.append(r)
        if r.method == "POST":
            return httpx.Response(201, json={"result": {"sys_id": "a1b2", "number": "INC1"}})
        if r.method == "PATCH":
            return httpx.Response(200, json={"result": {"sys_id": "a1b2"}})
        return httpx.Response(200, json={"result": {"sys_id": "a1b2", "state": "In Progress", "active": "true",
                                                    "assigned_to": "Beth"}})  # fmt: skip

    client.put(f"{API}/credentials/snow", headers=as_admin, json={"value": "pw"})
    services.desks._transport = httpx.MockTransport(answer)
    client.post(f"{API}/desks", headers=as_admin, json={
        "name": "Snow", "kind": "servicenow", "address": "https://x.example", "username": "orisoc",
        "credential": "snow", "is_enabled": True})  # fmt: skip
    case = client.post(f"{API}/cases", headers=as_analyst, json={"title": "Snow"}).json()["id"]
    client.post(f"{API}/cases/{case}/tickets", headers=as_analyst, json={"desk": "Snow"})
    client.patch(
        f"{API}/cases/{case}", headers=as_analyst, json={"note": "Hello", "for_desk": True}
    )
    soon(services)
    assert [(r.method, r.url.path) for r in sent] == [
        ("POST", "/api/now/table/incident"), ("PATCH", "/api/now/table/incident/a1b2"),
        ("GET", "/api/now/table/incident/a1b2")]  # fmt: skip
    assert (
        client.get(f"{API}/cases/{case}/tickets", headers=as_analyst).json()[0]["seen"]["assignee"]
        == "Beth"
    )
    services.desks._transport = None


# --- questions to computers ----------------------------------------------------------------------


@pytest.mark.parametrize("value", ["x' OR '1'='1", "a;b", "", "a'--"])
def test_values_never_become_sql(value: str) -> None:
    with pytest.raises(BadRequestError):
        statement("process_by_name", {"name": value})


def test_a_question_to_a_computer(
    client: TestClient,
    as_admin: Headers,
    as_analyst: Headers,
    as_viewer: Headers,
    services: Services,
) -> None:
    replies = [
        httpx.Response(
            200, json={"host_id": 1, "status": "online", "error": None, "rows": [{"name": "sshd"}]}
        ),
        httpx.Response(200, json={"host_id": 1, "status": "offline", "error": None, "rows": None}),
        httpx.Response(
            200, json={"host_id": 1, "status": "online", "error": "timeout", "rows": None}
        ),
        httpx.Response(404, json={}),
    ]
    sent: list[httpx.Request] = []

    def answer(r: httpx.Request) -> httpx.Response:
        sent.append(r)
        return replies[len(sent) - 1]

    client.put(f"{API}/credentials/fleet", headers=as_admin, json={"value": "fleet-token"})
    body = {
        "name": "Fleet",
        "address": "https://fleet.example",
        "credential": "fleet",
        "is_enabled": True,
    }
    assert (
        client.post(f"{API}/endpoints/connections", headers=as_analyst, json=body).status_code
        == 403
    )
    plain = {**body, "address": "http://fleet.example"}
    assert (
        client.post(f"{API}/endpoints/connections", headers=as_admin, json=plain).status_code == 400
    )
    assert (
        client.post(f"{API}/endpoints/connections", headers=as_admin, json=body).status_code == 201
    )
    services.endpoints._transport = httpx.MockTransport(answer)
    ask = {"connection": "Fleet", "computer": "web01.corp.example", "question": "process_by_name",
           "parameters": {"name": "sshd"}}  # fmt: skip
    assert client.post(f"{API}/endpoints/ask", headers=as_viewer, json=ask).status_code == 403
    states = [
        client.post(f"{API}/endpoints/ask", headers=as_analyst, json=ask).json()["status"]
        for _ in replies
    ]
    assert states == ["answered", "offline", "failed", "failed"]
    assert sent[0].url.path == "/api/v1/fleet/hosts/web01.corp.example/query"
    assert json.loads(sent[0].content)["query"].startswith("SELECT")
    assert sent[0].headers["authorization"] == "Bearer fleet-token"
    assert "fleet-token" not in client.get(f"{API}/endpoints", headers=as_analyst).text
    services.endpoints._transport = None
