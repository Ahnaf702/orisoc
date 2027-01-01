"""Boards of one's own: layout, versions, sharing and data with the rights of the viewer."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import REPO_ROOT
from app.siem.console_boards import templates
from tests.integration.test_compliance import API, Headers, person

B = f"{API}/console-boards"
KPI = {"id": "a", "type": "kpi", "title": "Open cases", "metric": "cases_open", "w": 3, "h": 2}
TABLE = {
    "id": "b",
    "type": "table",
    "title": "Cases",
    "dataset": "open_cases",
    "x": 3,
    "w": 9,
    "h": 4,
}


def make(client: TestClient, by: Headers, **more: Any) -> dict[str, Any]:
    made = client.post(
        B, headers=by, json={"title": f"Board {uuid4().hex[:5]}", "widgets": [KPI, TABLE], **more}
    )
    assert made.status_code == 201, made.text
    return dict(made.json())


def test_order_copies_versions_and_the_way_back(client: TestClient, as_analyst: Headers) -> None:
    made = make(client, as_analyst)
    path = f"{B}/{made['id']}"
    moved = {
        "title": "Mine",
        "hours": 48,
        "widgets": [
            {**TABLE, "x": 0, "y": 0},
            {**KPI, "x": 9, "y": 0},
            {**KPI, "id": "c", "x": 0, "y": 4},
        ],
        "version": 1,
    }
    assert client.put(path, headers=as_analyst, json=moved).json()["version"] == 2
    assert (
        client.put(path, headers=as_analyst, json=moved).status_code == 409
    )  # somebody else was faster
    assert (
        client.put(
            path, headers=as_analyst, json=moved | {"version": 2, "widgets": [KPI, KPI]}
        ).status_code
        == 422
    )
    client.put(f"{B}/drafts/{made['id']}", headers=as_analyst, json=moved | {"title": "Not ready"})
    found = client.get(path, headers=as_analyst).json()
    assert (found["data"]["title"], found["draft"]["value"]["title"]) == ("Mine", "Not ready")
    assert [w["id"] for w in found["data"]["widgets"]] == ["b", "a", "c"]
    back = client.post(f"{path}/restore/1", headers=as_analyst).json()
    assert (back["version"], [w["id"] for w in back["data"]["widgets"]]) == (3, ["a", "b"])
    assert [h["version"] for h in client.get(f"{path}/history", headers=as_analyst).json()] == [
        3,
        2,
        1,
    ]
    client.put(
        f"{B}/personal", headers=as_analyst, json={"favorites": [made["id"]], "landing": made["id"]}
    )
    everything = client.get(B, headers=as_analyst).json()
    assert everything["landing"] == made["id"]
    assert everything["boards"][0]["is_favorite"]
    assert client.delete(path, headers=as_analyst).status_code == 204
    assert client.get(B, headers=as_analyst).json()["landing"] is None


def test_a_shared_board_gives_no_rights_to_data(client: TestClient, as_admin: Headers) -> None:
    client.post(
        f"{API}/cases", headers=as_admin, json={"title": "For the board", "severity": "high"}
    )
    made = make(client, as_admin)
    path = f"{B}/{made['id']}"
    email, viewer = person(client, as_admin, "viewer")
    assert client.get(path, headers=viewer).status_code == 404
    shared = client.put(
        f"{path}/sharing", headers=as_admin, json={"shares": [{"who": email, "rights": ["view"]}]}
    )
    assert shared.status_code == 200, shared.text
    found = client.get(path, headers=viewer).json()
    assert found["rights"] == ["view"]
    for widget in found["data"]["widgets"]:
        mine = client.post(f"{B}/data", headers=as_admin, json={"widget": widget}).json()
        theirs = client.post(f"{B}/data", headers=viewer, json={"widget": widget}).json()
        assert mine["status"] == "ok"
        assert theirs["status"] == "denied"
        assert "For the board" not in str(theirs)
        assert not theirs.get("rows")
        assert (theirs.get("metric") or {}).get("value") is None
    for method, address, body in (("put", path, {"title": "Hers", "widgets": []}), ("put", f"{path}/sharing", {"shares": []}), ("get", f"{path}/export", None), ("delete", path, None)):  # fmt: skip
        more = {"json": body} if body else {}
        assert getattr(client, method)(address, headers=viewer, **more).status_code == 403, address
    assert client.put(f"{path}/sharing", headers=as_admin, json={"shares": []}).status_code == 200
    assert client.get(path, headers=viewer).status_code == 404
    assert made["id"] not in [b["id"] for b in client.get(B, headers=viewer).json()["boards"]]
    assert (
        client.put(
            f"{path}/sharing",
            headers=as_admin,
            json={"shares": [{"who": "nobody@example.com", "rights": ["view"]}]},
        ).status_code
        == 400
    )


def test_a_board_for_everybody_needs_a_second_person(
    client: TestClient, as_admin: Headers, as_analyst: Headers, as_viewer: Headers
) -> None:
    made = make(client, as_analyst)
    path = f"{B}/{made['id']}"
    everybody = {
        "shares": [{"who": "everyone", "rights": ["view", "edit"]}],
        "landing_for": ["viewer"],
    }
    client.put(f"{path}/sharing", headers=as_analyst, json=everybody)
    assert client.get(path, headers=as_viewer).status_code == 404
    assert client.post(f"{path}/approve", headers=as_analyst).status_code == 403
    assert client.post(f"{path}/approve", headers=as_admin).status_code == 200
    assert client.get(path, headers=as_viewer).status_code == 200
    assert client.get(B, headers=as_viewer).json()["landing"] == made["id"]
    # After that it does not change without somebody who may publish.
    change = {"title": "Changed", "widgets": [KPI]}
    assert client.put(path, headers=as_analyst, json=change).status_code == 403
    assert client.put(path, headers=as_admin, json=change).status_code == 200
    client.put(f"{path}/sharing", headers=as_analyst, json=everybody | {"landing_for": []})
    assert client.get(path, headers=as_viewer).status_code == 404  # a new circle, a new approval
    client.delete(path, headers=as_analyst)


def test_out_and_in_without_secrets_and_answers(
    client: TestClient, as_admin: Headers, as_analyst: Headers
) -> None:
    made = make(client, as_admin)
    out = client.get(f"{B}/{made['id']}/export", headers=as_admin).json()
    assert set(out["board"]) == {"title", "about", "hours", "query", "widgets"}
    assert "admin@example.com" not in str(out)
    taken = client.post(f"{B}/import", headers=as_analyst, json=out)
    assert taken.status_code == 201
    assert taken.json()["data"]["owner"] == "analyst@example.com"
    assert taken.json()["data"]["shares"] == []
    note = {"id": "n", "type": "text", "title": "Note", "text": "password: hunter2-hunter2"}
    for bad in ({"format": "x", "board": out["board"]}, out | {"board": out["board"] | {"widgets": [note]}}, out | {"board": out["board"] | {"owner": "x@example.com"}},
                out | {"board": out["board"] | {"widgets": [{**TABLE, "dataset": "users"}]}}):  # fmt: skip
        assert client.post(f"{B}/import", headers=as_analyst, json=bad).status_code == 400, bad


@pytest.mark.parametrize("name", templates())
def test_every_widget_of_a_ready_board_has_an_answer(
    client: TestClient, as_admin: Headers, name: str
) -> None:
    board = templates()[name]
    assert all(w["x"] + w["w"] <= 12 for w in board["widgets"])
    taken = {
        (x, y)
        for w in board["widgets"]
        for x in range(w["x"], w["x"] + w["w"])
        for y in range(w["y"], w["y"] + w["h"])
    }
    assert len(taken) == sum(
        w["w"] * w["h"] for w in board["widgets"]
    )  # nothing lies over something else
    for widget in board["widgets"]:
        found = client.post(f"{B}/data", headers=as_admin, json={"widget": widget, "query": ""})
        assert found.status_code == 200, found.text
        assert found.json()["status"] != "failed", widget
        assert found.json()["status"] == "ok" or found.json()["note"], widget


def test_the_filter_of_the_board_and_of_the_widget_both_count(
    client: TestClient, as_admin: Headers, as_viewer: Headers
) -> None:
    _send(client, as_admin)
    now = datetime.now(UTC)
    span = {
        "start": (now - timedelta(hours=2)).isoformat(),
        "end": (now + timedelta(minutes=5)).isoformat(),
    }

    def total(query: str | None, board: str = "") -> int:
        widget = {"id": "x", "type": "kpi", "title": "x", "query": query}
        answer = client.post(
            f"{B}/data", headers=as_admin, json={"widget": widget, "query": board, **span}
        ).json()
        assert "series" in answer, answer
        assert sum(sum(s["values"]) for s in answer["series"]) == answer["total"]
        return int(answer["total"])

    assert (
        total("host:pay-1"),
        total("host:pay-1,pay-2"),
        total("host:pay-1,pay-2", "user:anna"),
    ) == (3, 5, 2)
    split = client.post(
        f"{B}/data",
        headers=as_admin,
        json={
            "widget": {
                "id": "x",
                "type": "stacked",
                "title": "x",
                "query": "host:pay-*",
                "field": "host",
            },
            **span,
        },
    ).json()
    assert {s["name"]: sum(s["values"]) for s in split["series"]} == {"pay-1": 3, "pay-2": 2}
    heat = client.post(
        f"{B}/data",
        headers=as_admin,
        json={
            "widget": {"id": "x", "type": "heatmap", "title": "x", "query": "host:pay-*"},
            **span,
        },
    ).json()
    assert sum(map(sum, heat["grid"])) == 5
    assert (
        client.post(
            f"{B}/data",
            headers=as_admin,
            json={"widget": {"id": "x", "type": "kpi", "title": "x", "query": "( host:a"}},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{B}/data",
            headers=as_viewer,
            json={"widget": {"id": "x", "type": "kpi", "title": "x", "query": ""}},
        ).json()["status"]
        == "denied"
    )


def _send(client: TestClient, as_admin: Headers) -> None:
    import json

    made = client.post(
        f"{API}/sources",
        headers=as_admin,
        json={"name": f"Board {uuid4().hex[:5]}", "parser": "json", "transport": "http"},
    ).json()
    at = datetime.now(UTC).isoformat()
    lines = [
        json.dumps({"timestamp": at, "host": h, "user": u, "message": "x"})
        for h, u in (
            ("pay-1", "anna"),
            ("pay-1", "omar"),
            ("pay-1", "omar"),
            ("pay-2", "anna"),
            ("pay-2", "omar"),
        )
    ]
    sent = client.post(
        f"{API}/logs",
        headers={"Authorization": f"Bearer {made['key']}"},
        content="\n".join(lines),
    )
    assert sent.status_code in (200, 202), sent.text


def test_only_a_provider_sees_customers(
    client: TestClient, as_admin: Headers, as_analyst: Headers
) -> None:
    widget = {"id": "c", "type": "customers", "title": "Customers"}
    assert (
        client.post(f"{B}/data", headers=as_analyst, json={"widget": widget}).json()["status"]
        == "denied"
    )
    slug = f"bank{uuid4().hex[:5]}"
    created = client.post(
        f"{API}/tenants",
        headers=as_admin,
        json={
            "slug": slug,
            "name": "Bank of the test",
            "admin_email": f"a@{slug}.example",
            "admin_password": "correct-horse-battery",
        },
    )
    rows = client.post(f"{B}/data", headers=as_admin, json={"widget": widget}).json()["rows"]
    assert rows[0][1] == "active"
    if created.status_code == 201:
        assert "Bank of the test" in str(rows)


def test_a_dashboard_of_version_0_6_becomes_a_board_of_its_author(
    client: TestClient, as_analyst: Headers, services: Any
) -> None:
    """The statement of the migration, with a dashboard as version 0.6 stored it."""
    name = f"Morning {uuid4().hex[:5]}"
    old = {"description": "What the team looks at first", "panels": [
        {"title": "Failed", "query": "action:logon outcome:failure", "show": "time", "hours": 24, "warn_at": 10, "field": ""},
        {"title": "How many", "query": "", "show": "number", "hours": 72, "warn_at": 0, "field": ""},
        {"title": "Who", "query": "action:logon", "show": "top", "field": "", "hours": 72, "warn_at": 0},
        {"title": "Where", "query": "action:logon", "show": "top", "field": "src_ip", "hours": 72, "warn_at": 0}]}  # fmt: skip
    made = client.post(f"{API}/boards", headers=as_analyst, json={"name": name, **old})
    assert made.status_code == 201, made.text
    text = (REPO_ROOT / "postgres/migrations/0005_version_0_7.sql").read_text()
    statement = text[text.index("INSERT INTO config_records") : text.index("INSERT INTO config_history")]  # fmt: skip
    statement = statement.strip().rstrip(";").replace("%", "%%") + " AND r.name = %s"
    services.pg.run(statement, [name])
    found = next(
        b for b in client.get(B, headers=as_analyst).json()["boards"] if b["title"] == name
    )
    board = client.get(f"{B}/{found['id']}", headers=as_analyst).json()["data"]
    assert board["about"] == old["description"]
    assert [(w["type"], w["query"], w["field"], w["hours"], w["warn_at"], w["x"], w["y"]) for w in board["widgets"]] == [
        ("series", "action:logon outcome:failure", "", 24, 10, 0, 0), ("kpi", "", "", 72, None, 4, 0),
        ("distribution", "action:logon", "user", 72, None, 8, 0), ("distribution", "action:logon", "src_ip", 72, None, 0, 4)]  # fmt: skip
    for widget in board["widgets"]:
        assert (
            client.post(f"{B}/data", headers=as_analyst, json={"widget": widget}).status_code == 200
        )
