"""Ways through several parts of version 0.7 at once, as the release asks for them."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

from app.api.deps import Services
from app.reporting.datasets import DATASETS, Period, read
from app.services.users import PERMISSIONS
from app.siem.engine import Engine
from tests.integration.test_compliance import API, Headers, obligation, person
from tests.integration.test_delivery import send
from tests.integration.test_live_coverage import rule


def _source(client: TestClient, as_admin: Headers, services: Services, name: str) -> str:
    """A source that filled the user in every event of the last week."""
    made = client.post(f"{API}/sources", headers=as_admin, json={"name": name, "transport": "http", "parser": "json"})  # fmt: skip
    assert made.status_code == 201, made.text
    today = datetime.now(UTC).date()
    for back in range(1, 8):
        services.pg.run(
            "INSERT INTO source_quality (source_name, source_type, day, events, unparsed, filled) VALUES (%s, 'json', %s, 960, 0, %s)",
            [name, today - timedelta(days=back), json.dumps({"user": 960, "host": 960})],
        )
    return str(made.json()["key"])


def _report(client: TestClient, by: Headers, template: str) -> tuple[dict[str, Any], str]:
    now = datetime.now(UTC)
    made = client.post(f"{API}/reporting/runs", headers=by, json={
        "template": template, "start": (now - timedelta(days=1)).isoformat(), "end": (now + timedelta(minutes=1)).isoformat()})  # fmt: skip
    assert made.status_code in (201, 202), made.text
    path = f"{API}/reporting/runs/{made.json()['id']}"
    content = client.get(f"{path}/content", headers=by).json()
    assert content["is_intact"]
    return content["snapshot"], client.get(f"{path}/file.csv", headers=by).text


def test_a_branch_goes_on_sending_and_loses_the_user(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    """The number of events stays normal. Detection, controls and reports still say what is missing."""
    second = person(client, as_admin, "admin")[1]
    obligation(client, as_admin, second, "bangladesh-banking", "bb-ict-4")
    branch = f"Branch {uuid4().hex[:5]}"
    key = _source(client, as_admin, services, branch)
    needs_user = rule(client, as_admin, evaluation="scheduled", logic={
        "type": "threshold", "query": "action:account_locked", "threshold": 5, "group_by": ["user"]})  # fmt: skip
    needs_host = rule(client, as_admin, evaluation="scheduled", logic={
        "type": "threshold", "query": "action:account_locked", "threshold": 5, "group_by": ["host"]})  # fmt: skip
    send(client, key, 60, action="account_locked", user="")
    Engine(services.db, services.settings).run_all()
    services.quality.check()

    health = {
        h["rule_id"]: h for h in client.get(f"{API}/detections/health", headers=as_admin).json()
    }
    assert health[needs_user["id"]]["state"] == "degraded"
    assert "user" in health[needs_user["id"]]["gap"]
    assert health[needs_host["id"]]["state"] != "degraded"

    # One control, one finding, however often it is measured.
    for _ in range(3):
        result = client.post(f"{API}/compliance/controls/LOG-02/measure", headers=as_admin).json()
    assert result[0]["state"] == "failed"
    assert branch in [f["item"] for f in result[0]["measured"]["failing"]]
    findings = [f for f in client.get(f"{API}/findings", headers=as_admin).json() if f["control"] == "LOG-02" and f["status"] != "closed"]  # fmt: skip
    assert len(findings) == 1
    assert findings[0]["seen"] >= 3
    clauses = [c for o in client.get(f"{API}/compliance/assessment", headers=as_admin).json() for c in o["clauses"]
               if any(p.get("control") == "LOG-02" for p in c["parts"])]  # fmt: skip
    assert clauses
    assert all(c["state"] != "passed" for c in clauses)

    # Each report that depends on it names the gap, next to its figures.
    for template in (
        "analysts/source-outages",
        "platform/parser-quality",
        "detection",
        "compliance/control-failures",
    ):
        name = template if template in _templates(client, as_admin) else template.rpartition("/")[2]
        snapshot, text = _report(client, as_admin, name)
        assert branch in text, name
        assert snapshot["coverage"]["problems"] >= 1, name
    sent = client.post(f"{API}/console-boards/data", headers=as_admin, json={"widget": {
        "type": "table", "title": "What detection misses", "dataset": "affected_detections"}}).json()  # fmt: skip
    assert any(branch in row for row in sent["rows"])
    # With obligations, results and findings in place, every list can still be read.
    now = datetime.now(UTC)
    period = Period(now - timedelta(days=7), now + timedelta(minutes=1), now)
    for name, dataset in DATASETS.items():
        if not dataset.is_for_case:
            assert read(dataset, services, period, frozenset(PERMISSIONS)).status != "failed", name
    texts = read(DATASETS["applicability"], services, period, frozenset(PERMISSIONS))
    assert ["yes", "We are a bank in Bangladesh."] in [row[3:5] for row in texts.rows]
    matrix = read(DATASETS["control_matrix"], services, period, frozenset(PERMISSIONS))
    row = next(r for r in matrix.rows if r[0] == "LOG-02")
    assert row[2] == "failed"
    assert row[3] is not None
    for made in (needs_user, needs_host):
        client.delete(f"{API}/detections/{made['id']}", headers=as_admin)


def _templates(client: TestClient, by: Headers) -> set[str]:
    return {t["id"] for t in client.get(f"{API}/reporting/catalog", headers=by).json()["templates"]}


def test_one_person_in_both_steps_of_a_payment_is_in_the_report(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    made = client.post(f"{API}/sources", headers=as_admin, json={
        "name": f"Core {uuid4().hex[:5]}", "transport": "http", "parser": "banking"})  # fmt: skip
    assert made.status_code == 201, made.text
    now = datetime.now(UTC)

    def step(kind: str, user: str, payment: str, number: int) -> dict[str, Any]:
        return {"bank_event": kind, "system": "core_banking", "time": (now - timedelta(minutes=9 - number)).isoformat(), "sequence": number,
                "business_date": now.date().isoformat(), "currency": "BDT", "branch": "1", "channel": "branch", "transaction": payment, "amount": "500",
                "user": user, "account": "1", "to_account": "2"}  # fmt: skip

    alone, pair, clerk = f"T{uuid4().hex[:6]}", f"T{uuid4().hex[:6]}", f"clerk{uuid4().hex[:4]}"
    lines = [step("payment.created", clerk, alone, 1), step("payment.approved", clerk, alone, 2),
             step("payment.created", "nadia", pair, 3), step("payment.approved", "tareq", pair, 4)]  # fmt: skip
    sent = client.post(f"{API}/logs", headers={"X-OriSOC-Key": made.json()["key"]}, json=lines)
    assert sent.status_code in (200, 202), sent.text
    period = Period(now - timedelta(hours=1), now + timedelta(minutes=1), now)
    table = read(DATASETS["operator_conflicts"], services, period, frozenset(PERMISSIONS))
    found = [(row[1], row[2]) for row in table.rows]
    assert (clerk, 2) in found
    assert not {"nadia", "tareq"} & {user for user, _ in found}
