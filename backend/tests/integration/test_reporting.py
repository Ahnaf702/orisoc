"""Datasets, metrics and reports."""

import io
import json
import os
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.core.config import REPO_ROOT
from app.core.errors import QueryFailedError, UpstreamError
from app.reporting.catalog import BusinessCalendar, templates
from app.reporting.datasets import DATASETS, Period, _ask, read
from app.reporting.metrics import dictionary, measure
from app.reporting.narrative import check, facts, fixed, write
from app.reporting.schedule import ReportSchedule, slots
from app.reporting.setup import scheduler
from app.services.users import PERMISSIONS
from tests.integration.conftest import _headers
from tests.integration.test_compliance import API, Headers, person

NOW = datetime.now(UTC)
ALL = frozenset(PERMISSIONS)


@pytest.fixture(scope="module")
def case(client: TestClient, as_admin: Headers) -> str:
    found = client.get(f"{API}/alerts", headers=as_admin, params={"page_size": 3}).json()["alerts"]
    made = client.post(f"{API}/cases", headers=as_admin, json={
        "title": "=cmd|' /C calc'!A0", "severity": "critical", "alert_ids": [a["id"] for a in found]})  # fmt: skip
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


def test_every_dataset_can_be_read(services: Services, case: str) -> None:
    period = Period(NOW - timedelta(days=7), NOW + timedelta(hours=1), NOW, case)  # type: ignore[arg-type]
    broken = {}
    for dataset in DATASETS.values():
        table = read(dataset, services, period, ALL)
        if table.status == "failed":
            broken[dataset.id] = table.note
        for row in table.rows:
            assert len(row) == len(dataset.columns), dataset.id
        assert table.status != "nothing" or table.note, dataset.id
    assert broken == {}


# --- runs ------------------------------------------------------------------------------------------


R = f"{API}/reporting"
SPAN = {
    "start": (NOW - timedelta(days=7)).isoformat(),
    "end": (NOW + timedelta(minutes=5)).isoformat(),
}


@pytest.fixture(scope="module")
def second(client: TestClient, as_admin: Headers) -> Headers:
    return person(client, as_admin, "admin")[1]


def run(client: TestClient, by: Headers, template: str, **more: Any) -> dict[str, Any]:
    made = client.post(f"{R}/runs", headers=by, json={"template": template, **SPAN, **more})
    assert made.status_code == 201, made.text
    body: dict[str, Any] = made.json()
    assert body["status"] == "draft", body
    return body


def final(client: TestClient, second: Headers, row: dict[str, Any]) -> dict[str, Any]:
    assert client.post(f"{R}/runs/{row['id']}/review", headers=second).status_code == 200
    done = client.post(f"{R}/runs/{row['id']}/approve", headers=second)
    assert done.status_code == 200, done.text
    return dict(done.json())


@pytest.mark.parametrize("name", templates(), ids=str)
def test_every_named_report_can_be_made(services: Services, case: str, name: str) -> None:
    """All of them from one snapshot, also when there is nothing to show."""
    from app.reporting.engine import ReportEngine

    engine = ReportEngine(services.pg)
    period = Period(NOW - timedelta(days=7), NOW + timedelta(minutes=5), NOW, case)  # type: ignore[arg-type]
    doc, needs = engine.build(services, templates()[name], period, ALL, rows=5)
    assert doc["parts"]
    assert set(needs) <= ALL
    for part in doc["parts"]:
        assert part.get("status") != "failed", part
        if part["kind"] == "table" and not part["rows"]:
            assert part["note"], f"{name} {part['dataset']} is empty and does not say why"


def test_one_snapshot_in_every_format(
    client: TestClient, as_admin: Headers, case: str, services: Services, tmp_path: Any
) -> None:
    import docx
    import openpyxl

    row = run(
        client,
        as_admin,
        "incident",
        case_id=case,
        language="bn",
        remarks="<script>alert(1)</script>",
    )
    files = {
        f: client.get(f"{R}/runs/{row['id']}/file.{f}", headers=as_admin)
        for f in ("pdf", "csv", "xlsx", "docx", "html", "json", "zip")
    }
    assert {f: a.status_code for f, a in files.items()} == dict.fromkeys(files, 200)
    assert files["pdf"].content.startswith(b"%PDF")
    web = files["html"].text
    assert "<script" not in web
    assert "&lt;script&gt;" in web
    assert "default-src 'none'" in web
    # The title of the case is a formula. It is text in every spreadsheet.
    assert "'=cmd|" in files["csv"].content.decode("utf-8-sig")
    book = openpyxl.load_workbook(io.BytesIO(files["xlsx"].content))
    cells = [
        c
        for s in book
        for r in s.iter_rows()
        for c in r
        if isinstance(c.value, str) and c.value.startswith("=cmd")
    ]
    assert cells
    assert all(c.data_type == "s" for c in cells)
    paper = docx.Document(io.BytesIO(files["docx"].content))
    assert any("=cmd" in c.text for t in paper.tables for r in t.rows for c in r.cells)
    for text in (web, files["csv"].content.decode("utf-8-sig")):
        assert "ঘটনা নিয়ন্ত্রক" in text
        assert row["id"] in text  # numbers and ids are the same in every language
    told = json.loads(files["json"].content)
    if out := os.environ.get("KEEP_REPORTS"):
        for form, answer in files.items():
            Path(out, f"report.{form}").write_bytes(answer.content)
    assert told["report"]["sha256_of_snapshot"] == row["sha256"]
    key = services.signing.keys()[0]["public_key"]
    archive = tmp_path / "report.zip"
    archive.write_bytes(files["zip"].content)
    command = [
        sys.executable,
        str(REPO_ROOT / "scripts/verify_evidence.py"),
        str(archive),
        "--key",
        key,
    ]
    assert subprocess.run(command, capture_output=True, check=False).returncode == 0  # noqa: S603
    with (
        zipfile.ZipFile(io.BytesIO(files["zip"].content)) as old,
        zipfile.ZipFile(archive, "w") as new,
    ):
        for entry in old.namelist():
            new.writestr(
                entry,
                old.read(entry).replace(b"critical", b"low     ")
                if entry == "report.csv"
                else old.read(entry),
            )
    assert subprocess.run(command, capture_output=True, check=False).returncode == 1  # noqa: S603


def test_a_correction_never_overwrites(
    client: TestClient, as_admin: Headers, second: Headers, services: Services, case: str
) -> None:
    row = run(client, as_admin, "incident-register")
    path = f"{R}/runs/{row['id']}"
    before = client.get(f"{path}/content", headers=as_admin).json()
    assert before["is_intact"]
    assert client.post(f"{path}/approve", headers=second).status_code == 409
    assert client.post(f"{path}/review", headers=as_admin).status_code == 403
    assert (
        client.post(
            f"{path}/correct", headers=as_admin, json={"why": "The case has another title."}
        ).status_code
        == 409
    )
    final(client, second, row)
    # The data change, and the report does not.
    assert (
        client.patch(
            f"{API}/cases/{case}", headers=as_admin, json={"title": "Payments changed"}
        ).status_code
        == 200
    )
    again = client.get(f"{path}/content", headers=as_admin).json()
    assert again["snapshot"] == before["snapshot"]
    made = client.post(
        f"{path}/correct",
        headers=as_admin,
        json={"why": "The case has another title.", "read_again": True},
    ).json()
    assert (made["revision"], made["corrects"], made["status"]) == (2, row["id"], "draft")
    assert (
        client.get(path, headers=as_admin).json()["status"] == "final"
    )  # until somebody approved the new one
    final(client, second, made)
    assert client.get(path, headers=as_admin).json()["status"] == "superseded"
    old = client.get(f"{path}/file.html", headers=as_admin).text
    new = client.get(f"{R}/runs/{made['id']}/file.html", headers=as_admin).text
    assert "=cmd" in old
    assert "Payments changed" not in old
    assert "Payments changed" in new
    assert "The case has another title." in new
    assert client.delete(path, headers=as_admin).status_code == 409
    with pytest.raises(QueryFailedError), services.pg.tx() as c:
        c.execute("UPDATE report_runs SET snapshot = '{}' WHERE id = %s", [row["id"]])


def test_somebody_who_lost_a_right_sees_nothing_any_more(
    client: TestClient, as_admin: Headers, second: Headers
) -> None:
    email, reader = person(client, as_admin, "analyst")
    row = run(client, reader, "soc-daily")
    assert "cases:read" in row["needs"]
    shared = run(client, as_admin, "incident-register")
    link = client.post(
        f"{R}/runs/{shared['id']}/links", headers=as_admin, json={"recipient": email, "form": "csv"}
    )
    assert link.status_code == 201, link.text
    path = f"{R}/links/{link.json()['id']}"
    assert client.get(path, headers=reader).status_code == 200
    assert client.get(path, headers=as_admin).status_code == 404  # it is for somebody else
    assert [m["title"] for m in client.get(f"{R}/mine", headers=reader).json()] == [
        "Incident register"
    ]
    user = next(
        u for u in client.get(f"{API}/users", headers=as_admin).json() if u["email"] == email
    )
    assert (
        client.patch(
            f"{API}/users/{user['id']}", headers=as_admin, json={"role": "viewer"}
        ).status_code
        == 200
    )
    assert client.get(path, headers=reader).status_code == 401  # a new role ends every session
    reader = _headers(client, email)
    for address in (
        f"{R}/runs/{row['id']}",
        f"{R}/runs/{row['id']}/content",
        f"{R}/runs/{row['id']}/file.pdf",
        path,
    ):
        assert client.get(address, headers=reader).status_code == 403, address
    seen = client.get(f"{R}/runs", headers=reader).json()
    assert row["id"] not in [r["id"] for r in seen["runs"]]
    assert seen["total"] == len(seen["runs"])
    found = client.post(
        f"{R}/preview", headers=reader, json={"template": "incident-register", **SPAN}
    ).json()["snapshot"]
    assert [p["status"] for p in found["parts"]] == ["denied"]
    assert found["parts"][0]["total"] == 0
    assert "denied" in [
        a["what"] for a in client.get(f"{R}/runs/{row['id']}/access", headers=as_admin).json()
    ]
    # A person with the right to approve can still release a final report by name, and take it back.
    assert (
        client.post(
            f"{R}/runs/{shared['id']}/links", headers=as_admin, json={"recipient": email}
        ).status_code
        == 403
    )
    done = final(client, second, shared)
    given = client.post(
        f"{R}/runs/{done['id']}/links",
        headers=as_admin,
        json={"recipient": email, "release": True, "why": "He presents it to the board."},
    ).json()
    assert client.get(f"{R}/links/{given['id']}", headers=reader).status_code == 200
    assert client.delete(f"{R}/links/{given['id']}", headers=as_admin).status_code == 204
    assert client.get(f"{R}/links/{given['id']}", headers=reader).status_code == 403


def test_a_case_of_a_closed_group_is_in_no_report_of_others(
    client: TestClient, as_admin: Headers
) -> None:
    member, inside = person(client, as_admin, "admin")
    _, outside = person(client, as_admin, "admin")
    made = client.post(
        f"{API}/access/compartments",
        headers=as_admin,
        json={"name": f"Fraud {uuid4().hex[:5]}", "members": [member]},
    )
    assert made.status_code == 201, made.text
    case = client.post(
        f"{API}/cases",
        headers=inside,
        json={"title": "Secret transfer", "severity": "high", "compartment": made.json()["name"]},
    )
    assert case.status_code == 201, case.text
    row = run(client, inside, "incident-register")
    assert "Secret transfer" in client.get(f"{R}/runs/{row['id']}/file.csv", headers=inside).text
    assert client.get(f"{R}/runs/{row['id']}", headers=outside).status_code == 403
    other = run(client, outside, "incident-register")
    text = client.get(f"{R}/runs/{other['id']}/file.csv", headers=outside).text
    assert "Secret transfer" not in text
    # The number of cases does not give it away either.
    count = [
        client.get(f"{R}/metrics/cases_open", headers=h).json()["value"] for h in (inside, outside)
    ]
    assert count[0] == count[1] + 1


# --- texts of a model ---------------------------------------------------------------------------------


class Model:
    name, model, is_external, is_local, hide_names = "test", "test-1", True, True, True

    def __init__(self, answer: str) -> None:
        self.answer, self.seen = answer, ""

    def complete(self, system: str, messages: Any, **more: Any) -> str:
        self.seen = messages[0]["content"]
        if not self.answer:
            raise UpstreamError("It is down.")
        return self.answer


@pytest.fixture
def doc(services: Services) -> dict[str, Any]:
    from app.reporting.engine import ReportEngine

    period = Period(NOW - timedelta(days=7), datetime.now(UTC), datetime.now(UTC))
    return ReportEngine(services.pg).build(services, templates()["executive-summary"], period, ALL)[
        0
    ]


def test_an_invented_source_and_a_wrong_total_are_thrown_away(
    doc: dict[str, Any], monkeypatch: Any
) -> None:
    monkeypatch.setattr("app.reporting.narrative.may_share", lambda *a: True)
    known = facts(doc)
    opened = next(f["value"] for f in known["P1"]["figures"] if f["name"] == "Cases opened")
    answer = {"sentences": [
        {"text": f"{opened} cases were opened.", "cites": ["P1"]}, {"text": "4711 cases were opened.", "cites": ["P1"]},
        {"text": "All is well.", "cites": ["P99"]}, {"text": "The bank is compliant.", "cites": ["P1"]}, {"text": "No source.", "cites": []}]}  # fmt: skip
    model = Model("Here it is: " + json.dumps(answer))
    told = write(doc, model, "a@example.com", "en")
    assert [s["text"] for s in told["sentences"]] == [f"{opened} cases were opened."]
    assert [r["why"].split(".")[0] for r in told["rejected"]] == [
        "The number 4711 is not in P1", "It names P99, which is not in this report", "It decides something that only a person can decide", "It names no part of the report"]  # fmt: skip
    assert "Payments changed" not in model.seen  # titles of cases stay here
    assert told["checked_by"] == ""


def test_without_a_model_the_report_is_the_same(doc: dict[str, Any], monkeypatch: Any) -> None:
    simple = fixed(doc, "en")
    assert simple["sentences"]
    assert write(doc, None, "", "en")["sentences"] == simple["sentences"]
    monkeypatch.setattr("app.reporting.narrative.may_share", lambda *a: True)
    down = write(doc, Model(""), "a@example.com", "en")
    assert down["sentences"] == simple["sentences"]
    assert "did not answer" in down["note"]
    assert write(doc, Model("no json"), "a@example.com", "en")["by"] == "OriSOC"
    good, bad = check({"sentences": simple["sentences"]}, facts(doc))
    assert bad == []
    assert len(good) == min(12, len(simple["sentences"]))
    assert check({"sentences": [{"text": "১ cases", "cites": ["P1"]}]}, {"P1": {"v": "1"}})[1] == []


# --- schedules ------------------------------------------------------------------------------------------


def at(text: str, zone: str = "UTC") -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=ZoneInfo(zone)).astimezone(UTC)


def test_periods_follow_the_calendar_and_not_the_server() -> None:
    dhaka = BusinessCalendar(
        timezone="Asia/Dhaka", week_starts=6, days=[6, 0, 1, 2, 3], shifts=[6, 14, 22]
    )
    daily = ReportSchedule(
        template="soc-daily", cadence="daily", hour=7, wait_minutes=0, since=at("2026-12-01T00:00")
    )
    found = slots(daily, dhaka, at("2026-12-09T07:30", "Asia/Dhaka"))[-1]
    assert (found.start, found.end) == (
        at("2026-12-08T00:00", "Asia/Dhaka"),
        at("2026-12-09T00:00", "Asia/Dhaka"),
    )
    # Friday and Saturday are off in Bangladesh, so the report of Thursday comes on Sunday.
    assert [s.key for s in slots(daily, dhaka, at("2026-12-12T12:00", "Asia/Dhaka"))][
        -1
    ] == "daily:2026-12-09"
    assert [s.key for s in slots(daily, dhaka, at("2026-12-13T07:00", "Asia/Dhaka"))][-3:] == [
        "daily:2026-12-10",
        "daily:2026-12-11",
        "daily:2026-12-12",
    ]
    shift = ReportSchedule(
        template="analysts", cadence="shift", wait_minutes=10, since=at("2026-12-01T00:00")
    )
    now = at("2026-12-10T06:05", "Asia/Dhaka")
    assert slots(shift, dhaka, now)[-1].key == "shift:2026-12-09T14"  # ten minutes for late events
    night = slots(shift, dhaka, now + timedelta(minutes=5))[-1]
    assert (night.key, night.end - night.start) == ("shift:2026-12-09T22", timedelta(hours=8))
    # The days of the change of the clock have 23 and 25 hours.
    berlin = BusinessCalendar(timezone="Europe/Berlin")
    for day, hours in (("2026-03-30T08:00", 23), ("2026-10-26T08:00", 25)):
        found = slots(
            ReportSchedule(template="soc-daily", cadence="daily", hour=6),
            berlin,
            at(day, "Europe/Berlin"),
        )[-1]
        assert found.end - found.start == timedelta(hours=hours)
    for cadence, key, end in (("weekly", "weekly:2026-11-29", "2026-12-06T00:00"), ("monthly", "monthly:2026-11-01", "2026-12-01T00:00"),
                              ("quarterly", "quarterly:2026-07-01", "2026-10-01T00:00"), ("annual", "annual:2025-01-01", "2026-01-01T00:00")):  # fmt: skip
        last = slots(
            ReportSchedule(template="board", cadence=cadence),
            dhaka,
            at("2026-12-09T12:00", "Asia/Dhaka"),
        )[-1]  # type: ignore[arg-type]
        assert (last.key, last.end) == (key, at(end, "Asia/Dhaka"))


def test_a_schedule_makes_each_period_once_and_stops_without_its_owner(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:
    owner, mine = person(client, as_admin, "admin")
    reader, as_reader = person(client, as_admin, "analyst")
    body = {
        "name": f"Daily {uuid4().hex[:5]}",
        "template": "incident-register",
        "cadence": "daily",
        "hour": 0,
        "recipients": [reader],
        "forms": ["csv"],
    }
    made = client.post(f"{R}/schedules", headers=mine, json=body)
    assert made.status_code == 201, made.text
    record = made.json()["id"]
    assert (
        client.post(
            f"{R}/schedules",
            headers=mine,
            json=body | {"name": "Wrong", "recipients": ["nobody@example.com"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"{R}/schedules",
            headers=mine,
            json=body | {"name": "Wrong", "template": "final-report"},
        ).status_code
        == 400
    )
    work = scheduler(services.settings, services.pg, services.db)
    later = datetime.now(UTC) + timedelta(days=3)
    first = [r for r in work.run_due(later) if str(r["schedule_id"]) == record]
    assert len(first) == 3  # the service was off for three days
    assert [r["status"] for r in first] == ["draft"] * 3
    assert [r for r in work.run_due(later) if str(r["schedule_id"]) == record] == []
    assert client.get(f"{R}/mine", headers=as_reader).json() == []  # nothing before the approval
    row = json.loads(json.dumps(first[0], default=str))
    done = final(client, second, row)
    assert done["delivered"] == [{"recipient": reader, "form": "csv", "result": "sent"}]
    assert len(client.get(f"{R}/mine", headers=as_reader).json()) == 1
    # The recipient loses the right before the next one is delivered.
    users = {u["email"]: u["id"] for u in client.get(f"{API}/users", headers=as_admin).json()}
    client.patch(f"{API}/users/{users[reader]}", headers=as_admin, json={"role": "viewer"})
    next_ = final(client, second, json.loads(json.dumps(first[1], default=str)))
    assert "you need the right cases:read" in next_["delivered"][0]["result"]
    client.patch(f"{API}/users/{users[owner]}", headers=as_admin, json={"is_active": False})
    assert [
        r for r in work.run_due(later + timedelta(days=1)) if str(r["schedule_id"]) == record
    ] == []
    client.delete(f"{R}/schedules/{record}", headers=as_admin)


# --- figures with a known answer --------------------------------------------------------------------------


def test_figures_at_the_edges_of_a_period(services: Services) -> None:
    """Known cases: on the border, over midnight, opened again, paused, and without a step."""
    day = datetime(2031, 3, 30, tzinfo=UTC)
    rows = [  # created, acknowledged, contained, closed
        (day, 10, 60, 120), (day + timedelta(hours=23, minutes=59), 2, None, None), (day - timedelta(seconds=1), 1, 1, 1),
        (day + timedelta(days=1), 5, 5, 5), (day + timedelta(hours=5), None, None, None)]  # fmt: skip
    ids = []
    for created, *steps in rows:
        times = [created + timedelta(minutes=m) if m is not None else None for m in steps]
        found = services.pg.one(
            "INSERT INTO cases (title, severity, status, created_by, created_at, acknowledged_at, contained_at, closed_at, resolution) VALUES ('Edge', 'critical', %s, 'x', %s, %s, %s, %s, '') RETURNING id",
            ["closed" if times[2] else "open", created, *times])  # fmt: skip
        ids.append((found or {})["id"])
    services.pg.run("INSERT INTO case_pauses (case_id, reason, started_at, started_by, ended_at, ended_by) VALUES (%s, 'x', %s, 'x', %s, 'x')",
                    [ids[0], day + timedelta(minutes=70), day + timedelta(minutes=100)])  # fmt: skip
    services.pg.run(
        "INSERT INTO case_activity (case_id, kind, actor, text, ts) VALUES (%s, 'status', 'x', 'closed to open', %s)",
        [ids[0], day + timedelta(hours=3)],
    )
    period = Period(day, day + timedelta(days=1), day + timedelta(days=2))

    def value(name: str) -> Any:
        return measure(name, services, period, ALL)

    assert value("cases_opened").value == 3
    assert value("cases_closed").value == 2  # also the one from the evening before
    assert (
        value("cases_open").value - 2
        == (
            services.pg.one(
                "SELECT count(*) AS n FROM cases WHERE title <> 'Edge' AND closed_at IS NULL"
            )
            or {}
        )["n"]
    )
    assert value("cases_reopened").value == 1
    acknowledged = value("case_acknowledgment")
    assert (
        acknowledged.count,
        acknowledged.median,
        acknowledged.mean,
        acknowledged.beside["not_reached"],
    ) == (2, 6, 6, 1)
    closed = value("case_closure")
    assert (closed.median, closed.business_median) == (
        120,
        90,
    )  # the pause counts only for the calendar
    nothing = value("case_recovery")
    assert (nothing.value, nothing.status) == (None, "unknown")
    assert (value("false_alarm_share").value, value("alerts_raised").value) == (None, 0)
    services.pg.run("DELETE FROM cases WHERE title = 'Edge'")


def test_missing_data_are_never_a_zero(services: Services) -> None:
    empty = Period(datetime(2019, 1, 1, tzinfo=UTC), datetime(2019, 1, 2, tzinfo=UTC), NOW)
    for name in (
        "source_coverage",
        "records_readable",
        "events_received",
        "delivery_share",
        "payment_loss",
        "late_events",
        "recall",
        "ai_cost",
        "false_alarm_share",
        "service_level_share",
    ):
        found = measure(name, services, empty, ALL)
        assert (found.value, found.status) == (None, "unknown"), name
        assert found.note, name
    assert measure("cases_open", services, empty, frozenset()).status == "denied"


def test_the_dictionary_is_complete() -> None:
    from app.reporting.metrics import WORK

    assert set(dictionary()) == set(WORK)
    for metric in dictionary().values():
        assert metric.owner
        assert metric.population
        if "share" in metric.aggregation:
            assert metric.numerator, metric.id
            assert metric.denominator, metric.id
        if metric.unit == "minutes":
            assert metric.milestone, metric.id
            assert {"mean", "median", "p95", "count"} <= set(metric.aggregation)


def test_a_dataset_cannot_change_anything(services: Services) -> None:
    period = Period(NOW, NOW + timedelta(days=1), NOW)
    with pytest.raises(QueryFailedError):
        _ask("pg", "UPDATE cases SET title = 'x' RETURNING id", services, period)
