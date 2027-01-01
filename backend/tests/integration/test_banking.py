"""Payments from the log line to the alert: fraud across systems, lists, places, completeness, and
two tenants that see nothing of each other."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.siem.detector import Worker

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("config_records", "config_history", "source_claims", "reconciliations",
                  "geo_networks", "source_problems", "notifications", "notification_routes"):  # fmt: skip
        services.pg.run(f"DELETE FROM {table}")


@pytest.fixture
def worker(services: Services) -> Worker:
    return Worker(services.settings, services.db, services.pg)


@pytest.fixture
def core(client: TestClient, as_admin: Headers) -> tuple[str, str]:
    """A log source of its own for each test, with its key."""
    name = f"Core {uuid4().hex[:6]}"
    made = client.post(f"{API}/sources", headers=as_admin, json={
        "name": name, "transport": "http", "parser": "auto"})  # fmt: skip
    return name, made.json()["key"]


def pay(client: TestClient, key: str, *events: dict[str, Any], ago: int = 60) -> None:
    now = datetime.now(UTC)
    lines = [{"bank_event": "payment.created", "system": "core_banking",
              "time": (now - timedelta(seconds=ago - i)).isoformat(), "currency": "BDT", **e}
             for i, e in enumerate(events)]  # fmt: skip
    sent = client.post(f"{API}/logs", headers={"X-OriSOC-Key": key}, json=lines)
    assert sent.status_code in (200, 202), sent.text


def titles(services: Services, created: list[Any]) -> set[str]:
    return {a.rule_name for a in created}


def test_a_change_of_rights_and_an_unusual_approval_are_found(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, worker: Worker,
    core: tuple[str, str],
) -> None:  # fmt: skip
    """An administrator gives somebody the role of an approver, who then approves a large payment to
    a beneficiary that was changed an hour before."""
    _, key = core
    pay(client, key,
        {"bank_event": "role.changed", "actor": "dba7", "subject": "checker9", "role": "approver"},
        {"bank_event": "beneficiary.changed", "actor": "maker1", "beneficiary": "B-77"},
        {"transaction": "FT-1", "actor": "maker1", "initiator": "maker1", "beneficiary": "B-77", "amount": "250000"},
        {"bank_event": "payment.approved", "transaction": "FT-1", "actor": "checker9", "initiator": "maker1",
         "approver": "checker9", "beneficiary": "B-77", "amount": "250000"})  # fmt: skip
    found = titles(services, worker.tick())
    assert "Large payment approved soon after the person got more rights" in found
    assert "Large payment soon after a change of its beneficiary" in found
    assert "The same person took both steps of a payment" not in found
    # The references of the bank are stored nowhere.
    stored = services.db.query(
        f"SELECT count() FROM {services.db.analytics}.security_events "
        "WHERE position(raw, 'FT-1') > 0 OR position(toString(fields), 'B-77') > 0").rows[0][0]  # fmt: skip
    assert stored == 0


def test_one_person_for_both_steps(
    client: TestClient, services: Services, worker: Worker, core: tuple[str, str]
) -> None:
    pay(client, core[1],
        {"transaction": "FT-2", "actor": "solo", "initiator": "solo", "amount": "900"},
        {"bank_event": "payment.approved", "transaction": "FT-2", "actor": "solo", "initiator": "solo",
         "approver": "solo", "amount": "900"})  # fmt: skip
    found = titles(services, worker.tick())
    assert {"The same person took both steps of a payment",
            "The same person entered and approved a payment"} <= found  # fmt: skip


def test_lists_that_rules_read_and_fill(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services, worker: Worker,
    core: tuple[str, str],
) -> None:  # fmt: skip
    body = {"name": "service_accounts", "description": "Accounts of programs"}
    assert client.post(f"{API}/lists", headers=as_analyst, json=body).status_code == 403
    assert client.post(f"{API}/lists", headers=as_admin, json=body).status_code == 201
    watched = {"name": "watched_people", "rules": ["ORI-BANK-010"], "take": "user", "hours": 24}
    assert client.post(f"{API}/lists", headers=as_admin, json=watched).status_code == 201
    pay(client, core[1], {"actor": "svc_core", "channel": "branch", "transaction": "FT-3"}, ago=120)
    assert "Service account entered or approved a payment by hand" not in titles(
        services, worker.tick()
    )

    entries = f"{API}/lists/service_accounts/entries"
    assert client.post(entries, headers=as_admin, json={"values": ["SVC_Core"]}).json() == {
        "added": 1
    }
    # It counts from now on, so what happened before stays as it was decided.
    pay(client, core[1], {"actor": "svc_core", "channel": "branch", "transaction": "FT-4"}, ago=0)
    assert "Service account entered or approved a payment by hand" in titles(
        services, worker.tick()
    )
    filled = client.get(f"{API}/lists/watched_people/entries", headers=as_analyst).json()
    assert [(e["value"], e["state"]) for e in filled] == [("svc_core", "active")]
    assert filled[0]["origin"].startswith("alert:")

    removed = client.post(f"{entries}/remove", headers=as_admin, json={"values": ["svc_core"]})
    assert removed.json() == {"removed": 1}
    assert client.get(entries, headers=as_analyst).json()[0]["state"] == "expired"
    now = datetime.now(UTC)
    search = {"query": "user:@service_accounts", "range": {
        "start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(minutes=1)).isoformat()}}  # fmt: skip
    found = client.post(f"{API}/logs/search", headers=as_analyst, json=search)
    assert found.status_code == 200, found.text


def test_completeness_of_a_day(
    client: TestClient, as_admin: Headers, services: Services, worker: Worker, core: tuple[str, str]
) -> None:
    """Number 3 is lost, number 2 comes twice. After it is sent again, the day is complete."""
    name, key = core
    day = datetime.now(UTC).date()
    plan = {"source": name, "owner": "payments@example.com", "grace_minutes": 0, "cutoff": "00:00"}
    assert client.put(f"{API}/completeness/plans", headers=as_admin, json=plan).status_code == 200

    def payment(number: int) -> dict[str, Any]:
        return {"transaction": f"FT-{number}", "actor": "m", "amount": "10.00", "sequence": number,
                "business_date": str(day), "batch": "B1"}  # fmt: skip

    pay(client, key, *(payment(n) for n in (1, 2, 2, 4)))
    pay(client, key, {"bank_event": "batch.closed", "batch": "B1", "business_date": str(day),
                      "records": 4, "amount": "40.00", "first_number": 1, "last_number": 4})  # fmt: skip
    worker.completeness.check()
    result = client.get(f"{API}/completeness", headers=as_admin, params={"source": name}).json()
    row = result["results"][0]
    assert row["status"] == "mismatch", row
    assert row["figures"]["gaps"] == [[3, 3]]
    assert row["figures"]["duplicates"] == 1
    assert "states 4 records, 3 are stored" in " ".join(row["figures"]["wrong"])

    day_of = {"source": name, "business_date": str(day), "batch": "B1", "text": "Resent tomorrow"}
    assert (
        client.post(f"{API}/completeness/explain", headers=as_admin, json=day_of).status_code == 204
    )
    pay(client, key, payment(3))
    worker.completeness.check()
    row = client.get(f"{API}/completeness", headers=as_admin, params={"source": name}).json()[
        "results"
    ][0]
    assert row["status"] == "complete", row
    assert row["explained_by"] == "", "an explanation ends with the difference"
    assert (
        client.post(f"{API}/completeness/explain", headers=as_admin, json=day_of).status_code == 404
    )


def test_a_lost_mandatory_field_is_told_once_with_the_rules_that_need_it(
    client: TestClient, as_admin: Headers, services: Services, worker: Worker, core: tuple[str, str]
) -> None:
    name, key = core
    client.put(f"{API}/completeness/plans", headers=as_admin,
               json={"source": name, "mandatory": ["fields.beneficiary"]})  # fmt: skip
    client.put(
        f"{API}/credentials/bankchat", headers=as_admin, json={"value": "https://x.example/h"}
    )
    channel = client.post(f"{API}/messages/channels", headers=as_admin, json={
        "name": f"Bank {name}", "kind": "webhook", "credential": "bankchat"}).json()[0]["id"]  # fmt: skip
    client.post(f"{API}/messages/routes", headers=as_admin, json={
        "topic": "source", "min_severity": "medium", "channel_id": channel})  # fmt: skip
    now = datetime.now(UTC)
    plan = worker.completeness.plans.named(name)
    assert plan
    pay(client, key, *({"transaction": f"A{n}", "beneficiary": "B"} for n in range(40)))
    assert worker.completeness.check_fields(name, plan.data, now + timedelta(seconds=5)) == []
    pay(client, key, *({"transaction": f"B{n}"} for n in range(60)))
    later = now + timedelta(seconds=30)
    assert worker.completeness.check_fields(name, plan.data, later) == ["fields.beneficiary"]
    assert worker.completeness.check_fields(name, plan.data, later) == ["fields.beneficiary"]
    sent = [m for m in services.delivery.history() if "lost the mandatory field" in m.subject]
    assert len(sent) == 1, "told once"
    problem = services.pg.one("SELECT details FROM source_problems WHERE kind = 'mandatory'")
    assert problem
    assert "ORI-BANK-003" in problem["details"]["rules"]
    pay(client, key, *({"transaction": f"C{n}", "beneficiary": "B"} for n in range(400)))
    assert worker.completeness.check_fields(name, plan.data, now + timedelta(seconds=60)) == []
    assert any(m.subject.startswith("Over:") for m in services.delivery.history())


def test_impossible_travel(
    client: TestClient, as_admin: Headers, services: Services, worker: Worker
) -> None:
    table = ("network,city,latitude,longitude,accuracy_km,role\n203.0.113.0/24,Dhaka,23.8,90.4,50,\n"
             "198.51.100.0/24,London,51.5,-0.1,50,\n192.0.2.0/24,,,,,vpn\n")  # fmt: skip
    wrong = client.post(f"{API}/places", headers=as_admin, json={"csv": "network,city\nx,Dhaka\n"})
    assert wrong.status_code == 400
    assert client.post(f"{API}/places", headers=as_admin, json={"csv": table}).json() == {
        "networks": 3
    }
    key = client.post(f"{API}/sources", headers=as_admin, json={
        "name": f"VPN {uuid4().hex[:5]}", "transport": "http", "parser": "json"}).json()["key"]  # fmt: skip
    now = datetime.now(UTC)
    lines = [{"time": (now - timedelta(minutes=m)).isoformat(), "category": "authentication",
              "action": "logon", "outcome": "success", "user": user, "src_ip": ip}
             for m, user, ip in ((9, "nadia", "203.0.113.5"), (2, "nadia", "198.51.100.9"),
                                 (9, "tariq", "203.0.113.5"), (2, "tariq", "192.0.2.9"))]  # fmt: skip
    client.post(f"{API}/logs", headers={"X-OriSOC-Key": key}, json=lines)
    created = worker.travel.check()
    assert [a.user for a in created] == ["nadia"], "the VPN says nothing about tariq"
    assert created[0].severity == "high"
    assert worker.travel.check() == [], "the same pair once"
