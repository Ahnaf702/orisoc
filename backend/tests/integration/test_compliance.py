"""Obligations, controls, findings, duties, referrals, audits and the seal of the audit log."""

import io
import json
import subprocess
import sys
import threading
import time
import zipfile
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.compliance import packs
from app.compliance.audits import choose
from app.compliance.checks import CHECKS, Scope
from app.compliance.measure import score
from app.compliance.packs import controls
from app.compliance.populations import POPULATIONS, read
from app.core.config import REPO_ROOT
from app.core.errors import DatabaseUnavailableError, ForbiddenError, QueryFailedError
from app.services.credentials import CredentialInput
from app.siem.sources import SourceInput
from tests.integration.conftest import PASSWORD, _headers

API = "/api/v1"
Headers = dict[str, str]
NOW = datetime.now(UTC)
sys.path.insert(0, str(REPO_ROOT / "scripts"))


def person(client: TestClient, as_admin: Headers, role: str) -> tuple[str, Headers]:
    email = f"{role}-{uuid4().hex[:6]}@example.com"
    made = client.post(f"{API}/users", headers=as_admin,
                       json={"email": email, "display_name": role, "role": role, "password": PASSWORD})  # fmt: skip
    assert made.status_code == 201, made.text
    return email, _headers(client, email)


@pytest.fixture(scope="module")
def second(client: TestClient, as_admin: Headers) -> Headers:
    return person(client, as_admin, "admin")[1]


def obligation(
    client: TestClient, by: Headers, second: Headers | None, pack: str, instrument: str, **more: Any
) -> dict[str, Any]:
    known = packs.instrument(pack, instrument)
    assert known
    read = (
        {
            c.id: {"why": "We read the text that we bought."}
            for c in known[1].clauses
            if c.unconfirmed
        }
        if second
        else {}
    )
    more["clauses"] = read | more.get("clauses", {})
    made = client.post(f"{API}/compliance/obligations", headers=by, json={
        "pack": pack, "instrument": instrument, "applies": True, "why": "We are a bank in Bangladesh.",
        "owner": "compliance@example.com", "next_review": "2027-12-31", **more})  # fmt: skip
    assert made.status_code == 201, made.text
    body: dict[str, Any] = made.json()
    if second is None:
        return body
    decided = client.post(f"{API}/compliance/obligations/{body['id']}/decision", headers=second,
                          json={"approve": True, "version": body["version"]})  # fmt: skip
    assert decided.status_code == 200, decided.text
    return dict(decided.json())


def source(services: Services, name: str, days: int) -> None:
    services.sources.create(
        SourceInput(name=name, parser="json", transport="http", retention_days=days), "tests"
    )


def clause(client: TestClient, headers: Headers, name: str, number: str) -> dict[str, Any]:
    found = client.get(f"{API}/compliance/assessment", headers=headers).json()
    item = next(o for o in found if o["name"] == name)
    return dict(next(c for c in item["clauses"] if c["clause"] == number))


# --- obligations -----------------------------------------------------------------------------------


def test_nothing_counts_before_a_second_person_approved_it(
    client: TestClient, as_admin: Headers, second: Headers, as_analyst: Headers
) -> None:
    catalog = client.get(f"{API}/compliance/instruments", headers=as_analyst).json()
    assert {c["instrument"]["id"] for c in catalog} >= {
        "bb-ict-4",
        "bb-csf-1",
        "pci-dss-401",
        "swift-cscf-2027",
        "dora",
    }
    assert all(c["decision"] is None for c in catalog)
    assert next(c for c in catalog if c["instrument"]["id"] == "dora")["fits"] is False
    made = obligation(client, as_admin, None, "bangladesh-banking", "bb-ict-4")
    assert made["status"] == "review"
    assert client.get(f"{API}/compliance/assessment", headers=as_admin).json() == []
    path = f"{API}/compliance/obligations/{made['id']}/decision"
    assert client.post(path, headers=as_admin, json={"approve": True}).status_code == 403
    assert client.post(path, headers=as_analyst, json={"approve": True}).status_code == 403
    assert client.post(path, headers=second, json={"approve": True}).json()["status"] == "approved"
    found = client.get(f"{API}/compliance/assessment", headers=as_admin).json()
    assert found[0]["name"] == "Guideline on ICT Security"
    assert clause(client, as_admin, "Guideline on ICT Security", "5.17.1")["state"] == "untested"


def test_a_change_waits_and_the_approved_version_stays_in_force(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:
    before = obligation(client, as_admin, second, "security-operations", "cis-controls")
    obligation(client, as_admin, None, "security-operations", "cis-controls", clauses={
        "8.10": {"applies": False, "why": "Our own policy is stricter than this."}})  # fmt: skip
    valid = {r.name: r for r in services.compliance.obligations.valid()}
    assert valid["security-operations/cis-controls"].version == before["version"]
    assert clause(client, as_admin, "CIS Controls", "8.10")["conditions"] == {"retention_days": 90}


def test_an_unconfirmed_duty_cannot_be_approved_blindly(
    client: TestClient, as_admin: Headers, second: Headers
) -> None:
    made = obligation(client, as_admin, None, "bangladesh-law", "bd-csa-2026")
    path = f"{API}/compliance/obligations/{made['id']}/decision"
    refused = client.post(path, headers=second, json={"approve": True})
    assert refused.status_code == 409
    assert "Nobody confirmed 9(4)" in refused.json()["error"]["message"]


def test_wrong_numbers_and_clauses_are_refused(client: TestClient, as_admin: Headers) -> None:
    body = {"pack": "cards-and-swift", "instrument": "pci-dss-401", "applies": True, "why": "We issue cards.",
            "owner": "a@example.com", "next_review": "2027-12-31"}  # fmt: skip
    for more in ({"clauses": {"99.9": {}}}, {"clauses": {"10.4.1": {"hours": {"initial": 3}}}}, {"instrument": "pci-dss-9"},
                 {"clauses": {"10.4.1": {"applies": False}}}):  # fmt: skip
        assert client.post(
            f"{API}/compliance/obligations", headers=as_admin, json=body | more
        ).status_code in (400, 404, 422), more


# --- one measurement for several frameworks ----------------------------------------------------------


def test_the_stricter_number_fails_only_where_it_applies(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:
    source(services, "Card host", 120)
    source(services, "Office proxy", 120)
    obligation(client, as_admin, second, "security-operations", "cis-controls")  # 90 days for all
    obligation(
        client, as_admin, second, "cards-and-swift", "pci-dss-401", sources=["Card host"]
    )  # 365 days for one
    found = client.post(f"{API}/compliance/controls/LOG-05/measure", headers=as_admin).json()
    assert found[0]["state"] == "failed"
    assert [f["item"] for f in found[0]["measured"]["failing"]] == ["Card host"]
    assert clause(client, as_admin, "CIS Controls", "8.10")["state"] == "passed"
    strict = clause(client, as_admin, "PCI DSS", "10.5.1")
    assert strict["state"] == "failed"
    assert "1 of 1 sources are kept for less than 365 days: Card host." in strict["parts"][0]["why"]
    other = client.get(f"{API}/compliance/obligations/conflicts", headers=as_admin).json()
    values = next(c for c in other if c["condition"] == "retention_days")["values"]
    assert [v["value"] for v in values] == [90, 365]
    # One control, one result, two obligations.
    rows = [
        r
        for r in client.get(f"{API}/compliance/controls", headers=as_admin).json()["controls"]
        if r["control"]["id"] == "LOG-05"
    ]
    assert len(rows) == 1


def test_an_exception_stays_next_to_the_failure(
    client: TestClient, as_admin: Headers, second: Headers
) -> None:
    until = (NOW + timedelta(days=30)).isoformat()
    asked = client.post(f"{API}/compliance/controls/LOG-05/exceptions", headers=as_admin, json={
        "reason": "The new disks come in March.", "risk": "Older card events cannot be found.", "until": until}).json()  # fmt: skip
    path = f"{API}/compliance/exceptions/{asked['id']}/decision"
    assert client.post(path, headers=as_admin, json={"approve": True}).status_code == 403
    assert client.post(path, headers=second, json={"approve": True}).json()["status"] == "approved"
    found = client.get(f"{API}/compliance/controls", headers=as_admin).json()
    row = next(r for r in found["controls"] if r["control"]["id"] == "LOG-05")
    assert (row["state"], row["exception"]["decided_by"] != "") == ("failed", True)
    late = client.get(
        f"{API}/compliance/controls",
        headers=as_admin,
        params={"at": (NOW + timedelta(days=31)).isoformat()},
    ).json()
    row = next(r for r in late["controls"] if r["control"]["id"] == "LOG-05")
    assert (row["exception"], row["state"]) == (None, "stale")


def test_old_evidence_never_passes(services: Services) -> None:
    service = services.compliance
    service.measure("PRV-02")
    service.measure("CHG-01")
    now = service.overview()
    later = service.overview(datetime.now(UTC) + timedelta(days=40))
    fresh = {r["control"].id: r["state"] for r in now["controls"]}
    old = {r["control"].id: r["state"] for r in later["controls"]}
    assert fresh["CHG-01"] in ("passed", "failed")
    assert old["CHG-01"] == "stale"
    assert later["score"]["states"].get("passed", 0) == 0
    assert later["score"]["applicable"] == len(later["controls"])


def test_a_check_that_could_not_run_is_tried_again_soon(
    services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = services.compliance
    service.turn("test", on=True)

    def down(*_: object) -> None:
        raise DatabaseUnavailableError("The database is not reachable.")

    name = controls()["CHG-01"].check
    with monkeypatch.context() as broken:
        broken.setitem(CHECKS, name, down)
        assert service.measure("CHG-01")[0]["state"] == "unknown"
    for other in controls().values():
        if other.check and other.id != "CHG-01" and service.applies(other.id):
            service.measure(other.id)
    assert service.tick() == 0
    later = type(service)(
        service.pg,
        service.measured,
        service.findings,
        clock=lambda: datetime.now(UTC) + timedelta(minutes=16),
    )
    hourly = sum(c.every_hours * 60 <= 16 for c in controls().values())
    assert later.tick() == 1 + hourly
    service.turn("test", on=False)


def test_what_nobody_looked_at_lowers_the_score() -> None:
    base = {"control": controls()["LOG-01"]}
    found = score(
        [
            {**base, "state": s}
            for s in ("passed", "unknown", "stale", "untested", "failed", "not_applicable")
        ]
    )
    assert (found["applicable"], found["passed_percent"], found["assessed_percent"]) == (
        5,
        20.0,
        40.0,
    )
    assert found["failed_critical"] == ["LOG-01"]
    assert score([])["passed_percent"] is None


def test_every_check_runs_and_never_passes_without_data(services: Services) -> None:
    now = datetime.now(UTC)
    for name, work in CHECKS.items():
        answer = work(services.compliance.measured, Scope(), now)
        assert answer.summary, name
        assert answer.state(100) in ("passed", "failed", "partial", "unknown")
        if answer.population is None:
            assert answer.state(100) == "unknown", name
        empty = work(
            services.compliance.measured, Scope("nothing", ["there is no such source"]), now
        )
        if name in (
            "sources_complete",
            "required_fields",
            "clocks",
            "retention",
            "card_numbers",
            "deletion",
            "payments_complete",
        ):
            assert empty.state(100) == "unknown", name


def test_a_control_that_does_not_apply_needs_a_second_person(
    client: TestClient, as_admin: Headers, second: Headers
) -> None:
    path = f"{API}/compliance/controls/PAY-04/setting"
    assert client.put(path, headers=as_admin, json={"applies": False}).status_code == 400
    assert (
        client.put(
            path, headers=as_admin, json={"applies": False, "why": "We have no SWIFT connection."}
        ).status_code
        == 200
    )
    found = client.get(f"{API}/compliance/controls", headers=as_admin).json()
    assert found["pending_applicability"] == ["PAY-04"]
    assert (
        next(r for r in found["controls"] if r["control"]["id"] == "PAY-04")["state"] == "untested"
    )
    assert (
        client.post(f"{path}/decision", headers=as_admin, json={"approve": True}).status_code == 403
    )
    assert (
        client.post(f"{path}/decision", headers=second, json={"approve": True}).status_code == 200
    )
    found = client.get(f"{API}/compliance/controls", headers=as_admin).json()
    assert (
        next(r for r in found["controls"] if r["control"]["id"] == "PAY-04")["state"]
        == "not_applicable"
    )


def test_a_manual_result_counts_after_a_review(
    client: TestClient, as_admin: Headers, second: Headers
) -> None:
    body = {"state": "passed", "summary": "We restored the backup of 1 December on another server.", "population": 1, "passed": 1,
            "start": (NOW - timedelta(days=20)).isoformat(), "end": (NOW - timedelta(days=19)).isoformat(),
            "evidence": [{"kind": "document", "reference": "RESTORE-2026-12"}]}  # fmt: skip
    path = f"{API}/compliance/controls/RES-01/results"
    assert client.post(path, headers=as_admin, json=body | {"evidence": []}).status_code == 422
    made = client.post(path, headers=as_admin, json=body).json()

    def state() -> str:
        rows = client.get(f"{API}/compliance/controls", headers=as_admin).json()["controls"]
        return str(next(r for r in rows if r["control"]["id"] == "RES-01")["state"])

    assert state() == "untested"
    assert (
        client.post(f"{API}/compliance/results/{made['id']}/review", headers=as_admin).status_code
        == 403
    )
    assert (
        client.post(f"{API}/compliance/results/{made['id']}/review", headers=second).status_code
        == 200
    )
    assert state() == "passed"
    assert (
        client.post(f"{API}/compliance/controls/RES-01/measure", headers=as_admin).status_code
        == 400
    )


# --- findings ----------------------------------------------------------------------------------------


def test_one_finding_for_one_issue_until_somebody_else_confirms_the_repair(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:  # fmt: skip
    services.compliance.measure("LOG-05")
    services.compliance.measure("LOG-05")
    rows = [
        f
        for f in client.get(f"{API}/findings", headers=as_admin).json()
        if f["control"] == "LOG-05"
    ]
    assert len(rows) == 1
    finding = rows[0]
    assert finding["seen"] >= 2
    path = f"{API}/findings/{finding['id']}"
    assert client.patch(path, headers=as_admin, json={"status": "retest"}).status_code == 400
    assert client.patch(path, headers=as_admin, json={"cause": "The default of 90 days was kept.", "action": "Set 400 days.",
                                                      "response": "Agreed.", "owner": "admin@example.com"}).status_code == 200  # fmt: skip
    assert (
        client.post(
            f"{path}/retest", headers=second, json={"passed": True, "note": "Looked at it."}
        ).status_code
        == 409
    )
    row = next(s for s in services.sources.all() if s.name == "Card host")
    services.sources.update(
        row.id,
        SourceInput(name="Card host", parser="json", transport="http", retention_days=400),
        "tests",
    )
    services.compliance.measure("LOG-05")
    assert client.get(path, headers=as_admin).json()["status"] == "retest"
    done = {"passed": True, "note": "The setting is 400 days for the card host."}
    assert client.post(f"{path}/retest", headers=as_admin, json=done).status_code == 403
    closed = client.post(f"{path}/retest", headers=second, json=done).json()
    assert closed["status"] == "closed"
    # It comes back soon, so the same finding opens again and the first closure stays readable.
    services.sources.update(
        row.id,
        SourceInput(name="Card host", parser="json", transport="http", retention_days=30),
        "tests",
    )
    services.compliance.measure("LOG-05")
    again = client.get(path, headers=as_admin).json()
    assert (again["status"], again["reopened"]) == ("open", 1)
    assert [h["step"] for h in again["history"]].count("closed") == 1
    with pytest.raises(QueryFailedError), services.pg.tx() as c:
        c.execute("DELETE FROM finding_events")


# --- duties and referrals ------------------------------------------------------------------------------


def _case(client: TestClient, headers: Headers, severity: str = "critical") -> str:
    made = client.post(
        f"{API}/cases",
        headers=headers,
        json={"title": "Payments changed in the database", "severity": severity},
    )
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


def test_a_deadline_passes_and_nothing_is_sent(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:
    obligation(client, as_admin, second, "bangladesh-banking", "bb-csf-1")
    case = _case(client, as_admin)
    opened = client.post(f"{API}/cases/{case}/duties", headers=as_admin).json()
    assert [(d["recipient"], d["stage"], d["status"]) for d in opened] == [
        ("Bangladesh Bank and BGD e-GOV CIRT", "initial", "assessing")
    ]
    assert client.post(f"{API}/cases/{case}/duties", headers=as_admin).json() == []
    duty = opened[0]["id"]
    path = f"{API}/duties/{duty}"
    assert (
        client.post(
            f"{path}/receipt",
            headers=as_admin,
            json={"reference": "BB-1", "sent_at": NOW.isoformat()},
        ).status_code
        == 409
    )
    needed = {"is_needed": True, "why": "Payments were changed, so this is critical."}
    assert (
        client.post(f"{path}/assessment", headers=as_admin, json=needed).json()["status"]
        == "preparing"
    )
    assert (
        client.put(
            f"{path}/draft",
            headers=as_admin,
            json={"text": "On 1 January somebody changed payments."},
        ).status_code
        == 200
    )
    assert client.post(f"{path}/approval", headers=as_admin).status_code == 403
    late = services.duties
    late._clock = lambda: datetime.now(UTC) + timedelta(hours=73)
    try:
        assert late.follow()["missed"] == 1
        assert late.follow()["missed"] == 0
    finally:
        late._clock = lambda: datetime.now(UTC)
    now = next(d for d in client.get(f"{API}/duties", headers=as_admin).json() if d["id"] == duty)
    assert (now["status"], now["receipt"], now["sent_at"]) == ("missed", "", None)
    steps = [h["step"] for h in client.get(f"{path}/history", headers=as_admin).json()]
    assert steps == ["opened", "assessed", "drafted", "missed"]
    told = services.pg.all(
        "SELECT subject FROM notifications WHERE dedupe LIKE %s", [f"duty:{duty}:%"]
    )
    assert services.delivery.channels() == [] or told
    # A late message still needs an approval and a receipt, and stays late.
    assert client.post(f"{path}/approval", headers=second).status_code == 200
    sent = client.post(
        f"{path}/receipt",
        headers=as_admin,
        json={"reference": "BB-77", "sent_at": datetime.now(UTC).isoformat()},
    ).json()
    assert sent["status"] == "sent"
    assert services.compliance.measure("INC-04")[0]["state"] in ("passed", "failed")


def test_referrals_are_closed_to_others(
    client: TestClient, as_admin: Headers, as_analyst: Headers
) -> None:
    body = {
        "kind": "fraud",
        "title": "Payment T-0099 by one person",
        "facts": "The same person entered and approved T-0099.",
    }
    made = client.post(f"{API}/referrals", headers=as_analyst, json=body).json()
    assert set(made) == {"id", "status"}
    assert client.get(f"{API}/referrals", headers=as_analyst).status_code == 403
    assert client.get(f"{API}/referrals", headers=as_admin).status_code == 403
    role = {"description": "AML", "permissions": ["reports:read", "restricted:read"]}
    assert client.put(f"{API}/roles/aml-officer", headers=as_admin, json=role).status_code in (
        200,
        201,
    )
    _, officer = person(client, as_admin, "aml-officer")
    assert [r["title"] for r in client.get(f"{API}/referrals", headers=officer).json()] == [
        body["title"]
    ]
    done = client.post(f"{API}/referrals/{made['id']}/decision", headers=officer, json={
        "status": "no_action", "decision": "The exception was approved by the branch."})  # fmt: skip
    assert done.json()["decided_by"].startswith("aml-officer")


# --- audits ------------------------------------------------------------------------------------------


def test_samples_can_be_drawn_again() -> None:
    items = [
        {
            "id": f"i{n}",
            "at": f"{n:05}",
            "stratum": "a" if n % 4 else "b",
            "risk": 8 if n % 50 == 0 else 1,
        }
        for n in range(400)
    ]
    for method in ("random", "systematic", "stratified", "risk"):
        one = [
            i["id"]
            for i in choose(
                items, method, 40, "s" * 32 if method != "systematic" else "0123456789abcdef", []
            )
        ]  # type: ignore[arg-type]
        two = [
            i["id"]
            for i in choose(
                list(reversed(items)),
                method,
                40,
                "s" * 32 if method != "systematic" else "0123456789abcdef",
                [],
            )
        ]  # type: ignore[arg-type]
        assert len(one) == len(set(one)) == 40, method
        assert sorted(one) == sorted(two), method
    strata = [i["stratum"] for i in choose(items, "stratified", 40, "seed", [])]
    assert strata.count("b") == 10
    risky = [i for i in choose(items, "risk", 40, "seed", []) if i["risk"] == 8]
    assert len(risky) > 3
    assert len(choose(items, "full", 1, "seed", [])) == 400
    assert choose([], "random", 5, "seed", []) == []


def test_an_audit_from_its_plan_to_its_end(
    client: TestClient, as_admin: Headers, second: Headers, services: Services
) -> None:
    lead, as_lead = person(client, as_admin, "admin")
    member, as_member = person(client, as_admin, "admin")
    reviewer, as_reviewer = person(client, as_admin, "admin")
    plan = {"year": 2027, "items": [{"title": "Access", "programs": ["identity"], "month": 3, "likelihood": 2, "impact": 5},
                                    {"title": "Payments", "programs": ["banking"], "month": 9, "likelihood": 4, "impact": 5}]}  # fmt: skip
    assert client.put(f"{API}/audits/plan", headers=as_lead, json=plan).status_code == 200
    assert client.post(f"{API}/audits/plan/2027/approval", headers=as_lead).status_code == 403
    assert client.post(f"{API}/audits/plan/2027/approval", headers=second).status_code == 200
    assert [
        i["title"] for i in client.get(f"{API}/audits/plan/2027", headers=as_lead).json()["items"]
    ] == ["Payments", "Access"]
    body = {"name": f"Access {uuid4().hex[:5]}", "kind": "internal", "mandate": "Decision of the board of 5 December.",
            "scope": "Accounts and rights in OriSOC.", "programs": ["identity"], "start": (NOW - timedelta(days=30)).isoformat(),
            "end": datetime.now(UTC).isoformat(), "lead": lead, "team": [member], "reviewer": reviewer}  # fmt: skip
    assert (
        client.post(f"{API}/audits", headers=as_lead, json=body | {"auditees": [lead]}).status_code
        == 422
    )
    assert (
        client.post(f"{API}/audits", headers=as_lead, json=body | {"reviewer": lead}).status_code
        == 422
    )
    audit = client.post(f"{API}/audits", headers=as_lead, json=body).json()["id"]
    path = f"{API}/audits/{audit}"
    assert client.post(f"{path}/begin", headers=as_lead).status_code == 409  # nobody declared
    for who in (as_lead, as_member, as_reviewer):
        assert (
            client.post(
                f"{path}/declaration",
                headers=who,
                json={"person": "x@example.com", "is_independent": True},
            ).status_code
            == 200
        )
    begun = client.post(f"{path}/begin", headers=as_lead).json()
    assert begun["status"] == "fieldwork"
    assert {o["name"] for o in begun["data"]["obligations"]} >= {"Guideline on ICT Security"}
    detail = client.get(path, headers=as_lead).json()
    assert len(detail["papers"]) == 8

    drawn = client.post(f"{path}/samples", headers=as_lead, json={"title": "Accounts", "population": "accounts_created", "method": "random",
                        "size": 3, "rationale": "New accounts are the largest risk."}).json()  # fmt: skip
    assert drawn["counted"] >= 3
    assert len(drawn["items"]) == 3
    swapped = client.post(f"{API}/audits/samples/{drawn['id']}/replacement", headers=as_lead, json={
        "id": drawn["items"][0]["id"], "why": "This was an account of the test."}).json()  # fmt: skip
    assert swapped["items"][0]["id"] != drawn["items"][0]["id"]
    # More accounts are made afterwards, and the sample can still be drawn again.
    person(client, as_admin, "viewer")
    again = client.get(f"{API}/audits/samples/{drawn['id']}/repeat", headers=as_member).json()
    assert (again["is_same"], again["population_is_intact"], again["gone"]) == (True, True, 0)
    results = [{"id": i["id"], "result": "ok"} for i in swapped["items"]]
    results[0] = {"id": results[0]["id"], "result": "exception"}
    judge = f"{API}/audits/samples/{drawn['id']}/results"
    assert (
        client.post(
            judge, headers=as_lead, json={"items": results, "conclusion": "One is missing."}
        ).status_code
        == 400
    )
    results[0]["note"] = "There is no ticket."
    assert (
        client.post(
            judge, headers=as_lead, json={"items": results, "conclusion": "One has no ticket."}
        ).status_code
        == 200
    )
    assert (
        client.post(f"{API}/audits/samples/{drawn['id']}/review", headers=as_lead).status_code
        == 403
    )
    assert (
        client.post(f"{API}/audits/samples/{drawn['id']}/review", headers=as_reviewer).status_code
        == 200
    )

    asked = client.post(
        f"{path}/requests",
        headers=as_lead,
        json={"title": "List of leavers", "asked_of": "analyst@example.com"},
    ).json()
    as_analyst = _headers(client, "analyst@example.com")
    assert [
        r["title"] for r in client.get(f"{API}/audits/requests", headers=as_analyst).json()
    ] == ["List of leavers"]
    assert client.get(path, headers=as_analyst).status_code == 403
    answer = {
        "text": "Attached in the document store.",
        "evidence": [{"kind": "document", "reference": "HR-9"}],
    }
    assert (
        client.post(
            f"{API}/audits/requests/{asked['id']}/answer", headers=as_analyst, json=answer
        ).status_code
        == 200
    )
    found = client.post(f"{path}/findings", headers=as_lead, json={
        "title": "An account without a ticket", "severity": "medium", "expected": "Each account has a ticket.",
        "actual": "One of three has none."})  # fmt: skip
    assert found.status_code == 201, found.text
    assert (
        client.post(
            f"{path}/conclusion", headers=as_lead, json={"text": "The rights are mostly in order."}
        ).status_code
        == 409
    )
    for paper in detail["papers"]:
        body = {
            **paper["data"],
            "name": paper["name"],
            "version": paper["version"],
            "text": "Done.",
            "conclusion": "in_order",
        }
        assert (
            client.put(
                f"{API}/audits/papers/{paper['id']}", headers=as_member, json=body
            ).status_code
            == 200
        )
        review = f"{API}/audits/papers/{paper['id']}/review"
        assert client.post(review, headers=as_member, json={"accept": True}).status_code == 403
        assert (
            client.post(
                review, headers=as_reviewer, json={"accept": True, "comment": "Seen."}
            ).status_code
            == 200
        )
    assert (
        client.post(
            f"{path}/conclusion",
            headers=as_member,
            json={"text": "The rights are mostly in order."},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{path}/conclusion", headers=as_lead, json={"text": "The rights are mostly in order."}
        ).status_code
        == 200
    )
    assert client.post(f"{path}/close", headers=as_lead, json={"accept": True}).status_code == 403
    assert (
        client.post(f"{path}/close", headers=as_reviewer, json={"accept": True}).json()["status"]
        == "closed"
    )
    assert services.compliance.measure("GOV-02")[0]["state"] == "passed"


def test_an_auditor_from_outside_sees_only_his_audit(client: TestClient, as_admin: Headers) -> None:
    email = f"auditor-{uuid4().hex[:6]}@example.com"
    client.post(
        f"{API}/users",
        headers=as_admin,
        json={"email": email, "display_name": "A", "role": "auditor", "password": PASSWORD},
    )
    span = {
        "period_start": (NOW - timedelta(days=60)).isoformat(),
        "period_end": (NOW + timedelta(days=1)).isoformat(),
    }
    made = client.post(f"{API}/access/engagements", headers=as_admin, json={
        "name": f"Firm {uuid4().hex[:5]}", "auditors": [email], "access_until": (NOW + timedelta(days=5)).isoformat(), **span})  # fmt: skip
    assert made.status_code == 201, made.text
    as_auditor = _headers(client, email)
    assert client.get(f"{API}/audits", headers=as_auditor).json() == []
    other = client.get(f"{API}/audits", headers=as_admin).json()[0]["id"]
    assert client.get(f"{API}/audits/{other}", headers=as_auditor).status_code == 404
    assert client.get(f"{API}/findings", headers=as_auditor).status_code == 403
    own = client.post(f"{API}/audits", headers=as_admin, json={
        "name": f"External {uuid4().hex[:5]}", "kind": "external", "mandate": "Contract of December 2026.", "scope": "The audit log of OriSOC.",
        "programs": ["audit-system"], "start": (NOW - timedelta(days=30)).isoformat(), "end": NOW.isoformat(), "lead": email,
        "reviewer": "partner@firm.example"}).json()["id"]  # fmt: skip
    assert client.get(f"{API}/audits/{own}", headers=as_auditor).status_code == 200
    assert (
        client.delete(f"{API}/access/engagements/{made.json()['id']}", headers=as_admin).status_code
        == 204
    )
    assert client.get(f"{API}/audits/{own}", headers=as_auditor).status_code in (401, 403)


# --- the seal of the audit log --------------------------------------------------------------------------


def _verify(export: bytes, tmp_path: Path, key: str, *more: str) -> tuple[int, str]:
    file = tmp_path / f"{uuid4().hex}.zip"
    file.write_bytes(export)
    done = subprocess.run([sys.executable, REPO_ROOT / "scripts/verify_audit_log.py", file, "--key", key, *more],  # noqa: S603
                          capture_output=True, text=True, check=False)  # fmt: skip
    return done.returncode, done.stdout + done.stderr


def test_a_changed_or_missing_record_shows(
    client: TestClient, as_admin: Headers, services: Services, admin: Any, tmp_path: Path
) -> None:
    seal = services.seal
    services.audit.record(
        "seal.test",
        resource="first",
        details={"password": "never", "reason": "a test", "nested": {"api_token": "never"}},
    )
    time.sleep(1.2)
    first = seal.make(force=True)
    assert first
    assert first["number"] == 1
    assert first["records"] > 5
    row = services.db.query(
        f"SELECT details FROM {services.db.app}.audit_log WHERE action = 'seal.test'", account="rw"
    ).rows[0][0]
    assert "never" not in row
    for n in range(5):
        services.audit.record("seal.test", resource=f"second {n}")
    time.sleep(1.2)
    assert seal.make(force=True)
    good = client.post(f"{API}/audit-log/verify", headers=as_admin).json()
    assert (good["checkpoints"], good["problems"], good["missing"], good["has_receiver"]) == (
        2,
        [],
        0,
        False,
    )
    assert services.compliance.measure("LOG-08")[0]["state"] == "partial"  # nobody else has a copy
    start, end = (
        (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    )
    key = seal.public_key()["public_key"]

    def export() -> bytes:
        got = client.get(
            f"{API}/audit-log/export", headers=as_admin, params={"start": start, "end": end}
        )
        assert got.status_code == 200, got.text
        return got.content

    honest = export()
    assert _verify(honest, tmp_path, key)[0] == 0
    # Somebody changes the file on the way.
    with zipfile.ZipFile(io.BytesIO(honest)) as archive:
        files = {n: archive.read(n) for n in archive.namelist()}
    forged = io.BytesIO()
    with zipfile.ZipFile(forged, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content.replace(b"second 3", b"second 9"))
    code, text = _verify(forged.getvalue(), tmp_path, key)
    assert code == 1
    assert "a record was changed" in text
    # Somebody with the rights of the owner removes a record in the database.
    admin.command(
        f"DELETE FROM {services.db.app}.audit_log WHERE resource = 'second 2'",
        settings={"lightweight_deletes_sync": 2},
    )
    bad = client.post(f"{API}/audit-log/verify", headers=as_admin).json()
    assert [p["why"] for p in bad["problems"]] == ["1 records were removed after it was made."]
    assert services.compliance.measure("LOG-08")[0]["state"] == "failed"
    assert _verify(export(), tmp_path, key)[0] == 1
    with pytest.raises(QueryFailedError), services.pg.tx() as c:
        c.execute("UPDATE audit_checkpoints SET records = records - 1")


def test_a_record_that_never_arrived_leaves_a_gap(services: Services) -> None:
    from app.services import audit

    time.sleep(1.1)
    services.seal.make(force=True)
    services.audit.record("gap.test", resource="before")
    audit.next_number(services.audit.table)  # a record that got its number and was lost
    services.audit.record("gap.test", resource="after")
    time.sleep(1.2)
    made = services.seal.make(force=True)
    assert made
    assert [g["missing"] for g in made["gaps"]] == [1]


def test_the_independent_receiver(
    services: Services, client: TestClient, as_admin: Headers, tmp_path: Path
) -> None:
    import base64

    import audit_receiver

    key = base64.b64decode(services.seal.public_key()["public_key"])
    receiver = audit_receiver.Receiver(tmp_path / "copy", [key], "s" * 24, silence=0.02, alert="")
    server = ThreadingHTTPServer(("127.0.0.1", 0), audit_receiver.handler(receiver))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        services.credentials.save(
            "audit-copy", CredentialInput(value="s" * 24), "admin@example.com"
        )
        target = {"url": f"http://127.0.0.1:{server.server_port}/", "credential": "audit-copy"}
        assert (
            client.put(f"{API}/audit-log/receiver", headers=as_admin, json=target).status_code
            == 200
        )
        # The record that somebody removed above does not reach the copy unnoticed: the sum does not fit.
        with pytest.raises(Exception, match="did not take checkpoint"):
            services.seal.send()
        assert "refused" in (tmp_path / "copy" / "alerts.ndjson").read_text()
        services.pg.run("UPDATE audit_checkpoints SET copied_at = now() WHERE number <= 2")
        receiver.folder = tmp_path / "fresh"
        receiver.folder.mkdir()
        assert services.seal.send() >= 1
        copied = [
            json.loads(line)
            for line in (receiver.folder / "default.ndjson").read_text().splitlines()
        ]
        assert copied[-1]["records"]
        assert client.post(f"{API}/audit-log/verify", headers=as_admin).json()["not_copied"] == 0
        # Somebody turns the copy off. OriSOC says nothing more, and the receiver raises the alarm itself.
        assert (
            client.put(
                f"{API}/audit-log/receiver", headers=as_admin, json=target | {"is_enabled": False}
            ).status_code
            == 200
        )
        threading.Thread(target=receiver.watch, kwargs={"every": 0.1}, daemon=True).start()
        for _ in range(60):
            time.sleep(0.1)
            if receiver.is_silent:
                break
        assert '"silence"' in (receiver.folder / "alerts.ndjson").read_text()
    finally:
        server.shutdown()


def test_every_population_of_an_audit_can_be_read(services: Services) -> None:
    now = datetime.now(UTC)
    wanted = {s.population for p in packs.programs().values() for s in p.steps if s.population}
    assert wanted <= set(POPULATIONS)
    for name, source in POPULATIONS.items():
        found = read(services.pg, services.db, name, now - timedelta(days=30), now, restricted=True)
        assert len({i["id"] for i in found}) == len(found), name
        for item in found[:20]:
            assert item["id"], name
            assert isinstance(item["risk"], int), name
            assert item["text"] is not None, name
        if source.restricted:
            with pytest.raises(ForbiddenError):
                read(services.pg, services.db, name, now - timedelta(days=30), now)
