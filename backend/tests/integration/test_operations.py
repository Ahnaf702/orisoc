"""Cases, assets, response, behavior, hunting, network, reports and inputs, with both databases."""

import json
import socket
import struct
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.api.deps import Services
from app.core.config import Settings
from app.core.errors import BadRequestError, QueryFailedError
from app.siem.assets import AssetInput
from app.siem.behavior import BehaviorService
from app.siem.engine import Engine
from app.siem.inputs import INPUTS, InputData, InputService
from app.siem.pipeline import Incoming, Source
from app.siem.reports import ScheduleInput, next_run
from app.siem.response import KINDS, ActionInput, ResponseService
from app.siem.retro import match_history
from app.siem.rulebook import LibraryRule, build_events, load
from app.siem.schema import COLUMNS, Origin, as_list, normalize
from tests.integration.conftest import count

API = "/api/v1"
Headers = dict[str, str]


@pytest.fixture(scope="module")
def services(client: TestClient) -> Services:
    found: Services = client.app.state.services  # type: ignore[attr-defined]
    return found


def store(services: Services, events: list[dict[str, Any]], source: str = "Test") -> None:
    now = datetime.now(UTC)
    rows = [
        as_list(normalize(e, origin=Origin(source, "test"), event_id=uuid4(), received_at=now,
                          raw=str(e.get("raw") or json.dumps(e, default=str))))
        for e in events
    ]  # fmt: skip
    services.db.insert(f"{services.db.analytics}.security_events", rows, COLUMNS, account="ingest")


@pytest.fixture(scope="module")
def alert(services: Services) -> dict[str, Any]:
    """A real alert: events, a rule of the library, and the engine."""
    now = datetime.now(UTC)
    services.assets.create(
        AssetInput(name="pay-01", ip_addresses=["10.44.0.5"], owner="Finance", criticality=4,
                   kind="server"), "tests",
    )  # fmt: skip
    base = {"category": "authentication", "action": "logon", "host": "pay-01", "source_type": "linux",
            "src_ip": "203.0.113.44"}  # fmt: skip
    events = [{**base, "outcome": "failure", "user": f"u{i}", "timestamp": now - timedelta(seconds=300 - i)}
              for i in range(12)]  # fmt: skip
    events.append(
        {**base, "outcome": "success", "user": "paula", "timestamp": now - timedelta(seconds=200)}
    )
    store(services, events)
    engine = Engine(
        services.db, services.settings, assets=services.assets, behavior=services.behavior
    )
    rule = next(r for r in services.rules.all() if r.name == "Successful logon after brute force")
    created, error = engine.run_rule(rule, now - timedelta(minutes=30), now)
    assert (len(created), error) == (1, "")
    return created[0].model_dump(mode="json")


# --- risk ---


def test_risk_has_reasons_that_add_up(alert: dict[str, Any]) -> None:
    points = [int(r.split(" ")[0]) for r in alert["risk_reasons"]]
    assert min(100, sum(points)) == alert["risk_score"]
    assert any("pay-01 has critical importance" in r for r in alert["risk_reasons"])


# --- cases ---


def test_case_from_alert_to_closure(
    client: TestClient, as_admin: Headers, as_analyst: Headers, as_viewer: Headers,
    alert: dict[str, Any], services: Services,
) -> None:  # fmt: skip
    body = {
        "title": "Break-in on pay-01",
        "alert_ids": [alert["id"]],
        "assignee": "analyst@example.com",
    }
    assert client.post(f"{API}/cases", json=body, headers=as_viewer).status_code == 403
    assert client.post(f"{API}/cases", json={**body, "assignee": "viewer@example.com"},
                       headers=as_analyst).status_code == 400  # fmt: skip
    made = client.post(f"{API}/cases", json=body, headers=as_analyst)
    assert made.status_code == 201, made.text
    case = made.json()
    assert (case["severity"], case["alert_count"]) == ("critical", 1), "the severity of its alert"
    assert case["risk_score"] == alert["risk_score"]
    assert "T1110" in case["mitre"]
    url = f"{API}/cases/{case['id']}"
    follow = client.get(f"{API}/alerts/{alert['id']}", headers=as_analyst).json()["alert"]
    assert (follow["status"], follow["assignee"]) == ("investigating", "analyst@example.com")
    # One alert, one case.
    again = client.post(
        f"{API}/cases", json={"title": "Second", "alert_ids": [alert["id"]]}, headers=as_analyst
    )
    assert again.status_code == 409
    assert f"#{case['number']}" in again.json()["error"]["message"]

    query = {
        "range": {"start": alert["first_seen"], "end": datetime.now(UTC).isoformat()},
        "query": "user:paula",
    }
    event = client.post(f"{API}/logs/search", json=query, headers=as_analyst).json()["rows"][0]
    evidence = {"kind": "event", "event_id": event["event_id"], "timestamp": event["timestamp"]}
    kept = client.post(f"{url}/evidence", json=evidence, headers=as_analyst)
    assert kept.status_code == 201, kept.text
    assert len(kept.json()["sha256"]) == 64
    assert client.post(f"{url}/evidence", json=evidence, headers=as_analyst).status_code == 409
    bad = {"kind": "link", "value": "javascript:alert(1)"}
    assert client.post(f"{url}/evidence", json=bad, headers=as_analyst).status_code == 400

    analysis = client.post(f"{url}/analysis", headers=as_analyst).json()
    assert analysis["written_by"] == "local"
    assert all(o["events"] for o in analysis["observations"]), "every observation names events"
    ids = {i for o in analysis["observations"] for i in o["events"]}
    by_id = client.post(f"{API}/logs/search", json={**query, "query": f"event_id:{event['event_id']}"},
                        headers=as_analyst).json()  # fmt: skip
    assert [r["event_id"] for r in by_id["rows"]] == [event["event_id"]]
    wrong = client.post(
        f"{API}/logs/search", json={**query, "query": "event_id:5"}, headers=as_analyst
    )
    assert wrong.status_code in (400, 422)
    assert event["event_id"] in ids
    assert analysis["recommendations"]
    assert not set(analysis["hypotheses"]) & {o["text"] for o in analysis["observations"]}

    for change, code in (
        ({"status": "closed"}, 400), ({"status": "closed", "resolution": "true_positive"}, 400),
        ({}, 400), ({"escalation": 2, "note": "Needs the server team"}, 200), ({"escalation": 9}, 422),
        ({"status": "contained"}, 200),
        ({"status": "closed", "resolution": "true_positive", "closing_note": "Password was reset"}, 200),
        ({"title": "Other title"}, 409),
    ):  # fmt: skip
        assert client.patch(url, json=change, headers=as_analyst).status_code == code, change
    detail = client.get(url, headers=as_analyst).json()
    kinds = [a["kind"] for a in detail["activity"]]
    for kind in (
        "created",
        "alert",
        "evidence",
        "analysis",
        "escalation",
        "note",
        "status",
        "closed",
    ):
        assert kind in kinds
    assert [t["kind"] for t in detail["timeline"]] == ["alert", "evidence"]
    closed = client.get(f"{API}/alerts/{alert['id']}", headers=as_analyst).json()["alert"]
    assert closed["status"] == "resolved"

    report = client.post(f"{url}/report", headers=as_analyst).json()
    pdf = client.get(f"{API}/reports/{report['id']}.pdf", headers=as_analyst)
    assert pdf.content.startswith(b"%PDF-")
    text = client.get(f"{API}/reports/{report['id']}.csv", headers=as_analyst).text
    assert "Password was reset" in text
    assert kept.json()["sha256"] in text
    # History cannot be rewritten, not even by the application itself.
    for statement in ("UPDATE case_activity SET text = 'x'", "DELETE FROM case_activity"):
        with pytest.raises(QueryFailedError):
            services.pg.run(statement)


def test_case_numbers_do_not_collide(services: Services) -> None:
    from app.siem.cases import CaseInput

    numbers: list[int] = []

    def create(index: int) -> None:
        numbers.append(services.cases.create(CaseInput(title=f"Parallel {index}"), "tests").number)

    threads = [threading.Thread(target=create, args=(i,)) for i in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(set(numbers)) == 12


# --- assets ---


def test_asset_import_vulnerabilities_and_groups(client: TestClient, as_analyst: Headers) -> None:
    csv = (
        "name,kind,ip_addresses,owner,criticality,software,environment\n"
        "Web-01,server,10.45.0.1;10.45.0.2,Shop,3,nginx 1.30; openssl 3.5,it\n"
        "plc-7,ot_controller,10.45.9.7,Plant,4,,ot\nbad name,server,not-an-ip,,,,\n"
    )
    report = client.post(f"{API}/assets/import?source=cmdb", content=csv, headers=as_analyst).json()
    assert (report["created"], report["updated"], len(report["errors"])) == (2, 0, 1)
    assert "Record 3" in report["errors"][0]
    again = client.post(f"{API}/assets/import?source=cmdb", content="name,owner\nweb-01,Web team\n",
                        headers=as_analyst).json()  # fmt: skip
    assert again["updated"] == 1
    page = client.get(f"{API}/assets?search=web-01", headers=as_analyst).json()
    web = page["assets"][0]
    assert (web["owner"], web["criticality"], web["software_count"]) == ("Web team", 3, 2), (
        "the rest stays"
    )

    scan = "asset,cve,title,cvss,exploited\n10.45.0.2,cve-2026-1,Bad,9.8,true\nweb-01,CVE-2026-2,Small,3.1,false\nnobody,CVE-2026-3,x,5,false\n"
    found = client.post(
        f"{API}/assets/import-vulnerabilities", content=scan, headers=as_analyst
    ).json()
    assert (found["created"], len(found["errors"])) == (2, 1)
    after = client.get(f"{API}/assets/{web['id']}", headers=as_analyst).json()
    assert after["asset"]["exploited"] == 1
    assert after["asset"]["risk_score"] > web["risk_score"]
    assert any("used by attackers" in r for r in after["asset"]["risk_reasons"])
    # The next scan does not name the first one any more: it counts as fixed.
    client.post(f"{API}/assets/import-vulnerabilities", content="asset,cve,cvss\nweb-01,CVE-2026-2,3.1\n",
                headers=as_analyst)  # fmt: skip
    fixed = client.get(f"{API}/assets/{web['id']}", headers=as_analyst).json()
    assert {v["cve"]: v["status"] for v in fixed["vulnerabilities"]} == {
        "CVE-2026-1": "fixed", "CVE-2026-2": "open"}  # fmt: skip

    group = {"network": "10.45.0.0/16", "environment": "ot"}
    assert (
        client.put(f"{API}/assets/groups/Plant", json=group, headers=as_analyst).status_code == 200
    )
    members = client.get(f"{API}/assets?group=Plant", headers=as_analyst).json()["assets"]
    assert [a["name"] for a in members] == ["plc-7"]
    link = {"depends_on": members[0]["id"], "note": "reads values"}
    assert (
        client.post(
            f"{API}/assets/{web['id']}/dependencies", json=link, headers=as_analyst
        ).status_code
        == 204
    )
    linked = client.get(f"{API}/assets/{members[0]['id']}", headers=as_analyst).json()
    assert [a["name"] for a in linked["used_by"]] == ["web-01"]
    assert linked["groups"] == ["Plant"]
    assert fixed["history"][-1]["actor"] == "analyst@example.com"


def test_discovery_finds_hosts_and_devices(
    client: TestClient, as_analyst: Headers, services: Services
) -> None:
    now = datetime.now(UTC)
    flow = {
        "category": "network",
        "source_type": "flow",
        "src_ip": "10.46.0.9",
        "dst_ip": "203.0.113.5",
    }
    store(services, [{"host": "pay-01.corp.example", "source_type": "windows", "timestamp": now},
                     {"host": "new-host-1", "source_type": "linux", "timestamp": now}, *[{**flow, "timestamp": now}] * 3,
                     {**flow, "src_ip": "203.0.113.6", "dst_ip": "10.46.0.9", "timestamp": now}])  # fmt: skip
    found = client.post(f"{API}/assets/discover", headers=as_analyst).json()
    assert {"new-host-1", "10.46.0.9"} <= set(found)
    assert "203.0.113.6" not in found, "the internet is not our inventory"
    assert not {"pay-01", "pay-01.corp.example"} & set(found), "it is known by its short name"
    assert client.post(f"{API}/assets/discover", headers=as_analyst).json() == []
    page = client.get(f"{API}/assets?unconfirmed=true", headers=as_analyst).json()
    assert page["unconfirmed"] >= 2


# --- response ---


def request(client: TestClient, headers: Headers, **values: Any) -> httpx.Response:
    body = {"kind": "block_ip", "target": "203.0.113.44", "reason": "Attacked pay-01", **values}
    return client.post(f"{API}/response/actions", json=body, headers=headers)  # type: ignore[return-value]


def test_everything_is_simulated_by_default(
    client: TestClient, as_analyst: Headers, as_admin: Headers
) -> None:
    catalog = client.get(f"{API}/response/catalog", headers=as_analyst).json()
    assert catalog["mode"] == "simulation"
    assert all(k["adapters"] == ["simulation"] for k in catalog["kinds"])
    done = request(client, as_analyst).json()
    assert (done["status"], done["mode"]) == ("done", "simulation")
    assert "Nothing was changed" in done["result"]
    for adapter in ("platform", "webhook"):
        assert request(client, as_analyst, adapter=adapter).status_code == 400
    lists = client.get(f"{API}/response/blocklists", headers=as_admin).json()
    assert lists["ip"]["entries"] == []


def live(
    services: Services, handler: Any = None, **values: Any
) -> tuple[ResponseService, list[str]]:
    settings = services.settings.model_copy(update={
        "response_mode": "live", "response_webhook_url": SecretStr("https://soar.example/hook"),
        "response_webhook_secret": SecretStr("s3cret"), "response_protected": "10.0.0.53,corp.example,dc01",
        "response_approved_programs": "collect.ps1", **values})  # fmt: skip
    messages: list[str] = []
    transport = httpx.MockTransport(handler or (lambda _: httpx.Response(202)))
    return ResponseService(services.pg, settings, escalate=services.cases.escalate,
                           notify=lambda t: not messages.append(t), transport=transport), messages  # fmt: skip


def test_live_actions_need_another_person(services: Services) -> None:
    response, _ = live(services)
    action = response.request(ActionInput(kind="block_ip", target="203.0.113.44", reason="Attack seen",
                                          adapter="platform"), "ann")  # fmt: skip
    assert action.status == "waiting"
    assert response.blocklist("ip") == [], "nothing happens before the approval"
    with pytest.raises(Exception, match="Another person"):
        response.decide(action.id, True, "ann")
    done = response.decide(action.id, True, "bob")
    assert (done.status, done.decided_by) == ("done", "bob")
    assert response.blocklist("ip") == ["203.0.113.44"]
    with pytest.raises(Exception, match="not waiting"):
        response.decide(action.id, True, "carl")
    back = response.undo(action.id, "It was a mistake", "ann")
    assert back.status == "waiting", "the way back needs an approval too"
    response.decide(back.id, True, "bob")
    assert response.blocklist("ip") == []
    assert response.get(action.id).status == "rolled_back"
    assert [s.step for s in response.steps(action.id)] == [
        "requested", "approved", "done", "undo_requested", "rolled_back"]  # fmt: skip


def test_two_approvals_at_once_carry_out_one_action(services: Services) -> None:
    calls: list[bytes] = []

    def slow(req: httpx.Request) -> httpx.Response:
        calls.append(req.content)
        time.sleep(0.2)
        return httpx.Response(200)

    response, _ = live(services, slow)
    action = response.request(ActionInput(kind="isolate_host", target="ws-9", reason="Malware found",
                                          adapter="webhook"), "ann")  # fmt: skip
    results: list[str] = []

    def approve(who: str) -> None:
        try:
            results.append(response.decide(action.id, True, who).status)
        except Exception as exc:
            results.append(type(exc).__name__)

    threads = [threading.Thread(target=approve, args=(w,)) for w in ("bob", "carl", "dora")]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == ["ConflictError", "ConflictError", "done"]
    assert len(calls) == 1


def test_webhook_is_signed_and_failures_are_visible(services: Services) -> None:
    import hashlib
    import hmac

    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200 if len(seen) == 1 else 500)

    response, _ = live(services, handler)
    for expected in ("done", "failed"):
        action = response.request(ActionInput(kind="lock_user", target="CORP-bob", reason="Taken over",
                                              adapter="webhook"), "ann")  # fmt: skip
        assert response.decide(action.id, True, "bob").status == expected
    signature = hmac.new(b"s3cret", seen[0].content, hashlib.sha256).hexdigest()
    assert seen[0].headers["X-OriSOC-Signature"] == f"sha256={signature}"
    assert json.loads(seen[0].content)["approved_by"] == "bob"


@pytest.mark.parametrize(("kind", "target", "more", "message"), [
    ("block_ip", "10.0.0.0/8", {}, "too large"), ("block_ip", "10.0.0.0/24", {}, "protected"),
    ("block_ip", "127.0.0.1", {}, "cannot be blocked"), ("block_ip", "1.2.3", {}, "valid target|not an address"),
    ("block_domain", "example", {}, "valid target"), ("block_domain", "www.corp.example", {}, "protected"),
    ("block_url", "https://portal.corp.example/x", {}, "protected"), ("isolate_host", "DC01.corp.example", {}, "protected"),
    ("block_hash", "abc", {}, "valid target"), ("isolate_host", "a; rm -rf /", {}, "valid target"),
    ("run_program", "ws-1", {"program": "evil.exe"}, "not on the list"), ("run_program", "ws-1", {}, "is required"),
    ("lock_user", "bob", {"x": "y"}, "not a parameter"), ("format_disk", "ws-1", {}, "no action"),
])  # fmt: skip
def test_dangerous_or_wrong_targets_are_refused(
    services: Services, kind: str, target: str, more: dict[str, str], message: str
) -> None:
    response, _ = live(services)
    adapter = "simulation" if kind == "format_disk" else "webhook"
    with pytest.raises(Exception, match=message):
        response.request(ActionInput(kind=kind, target=target, reason="A reason", adapter=adapter,  # type: ignore[arg-type]
                                     parameters=more), "ann")  # fmt: skip


def test_every_kind_can_be_simulated(services: Services) -> None:
    targets = {"host": "ws-1", "ip": "198.51.100.7", "domain": "bad.example", "url": "https://bad.example/a",
               "hash": "a" * 64, "user": "bob", "text": "Please look", "case": "x"}  # fmt: skip
    from app.siem.cases import CaseInput

    case = services.cases.create(CaseInput(title="For simulation"), "tests")
    response, _ = live(services)
    for name, kind in KINDS.items():
        parameters = {p: "collect.ps1" if p == "program" else "Staff" for p in kind.needs}
        action = response.request(ActionInput(kind=name, target=targets[kind.target], reason="Exercise",
                                              parameters=parameters, case_id=case.id), "ann")  # fmt: skip
        assert (action.status, action.mode) == ("done", "simulation"), name
    assert services.cases.get(case.id).escalation == 1, "a simulation changes nothing"


def test_old_requests_expire(services: Services) -> None:
    response, _ = live(services)
    action = response.request(ActionInput(kind="isolate_host", target="ws-3", reason="Old request",
                                          adapter="webhook"), "ann")  # fmt: skip
    services.pg.run(
        "UPDATE response_actions SET requested_at = now() - interval '2 days' WHERE id = %s",
        [action.id],
    )
    with pytest.raises(Exception, match="expired"):
        response.decide(action.id, True, "bob")


def test_the_audit_chain_shows_changes(
    client: TestClient, services: Services, as_admin: Headers, admin_settings: Any
) -> None:
    from app.cli.migrate import connect_postgres

    chain = client.get(f"{API}/response/audit", headers=as_admin).json()
    assert chain["is_intact"]
    assert chain["entries"] > 10
    for statement in ("UPDATE response_audit SET actor = 'x'", "DELETE FROM response_audit"):
        with pytest.raises(QueryFailedError):
            services.pg.run(statement)
    with connect_postgres(admin_settings) as owner:  # somebody with full rights on the server
        owner.execute("SELECT set_config('app.tenant', 'default', false)")
        owner.execute("ALTER TABLE response_audit DISABLE TRIGGER append_only")
        owner.execute("ALTER TABLE response_audit NO FORCE ROW LEVEL SECURITY")
        owner.execute(
            "UPDATE response_audit SET actor = 'nobody' WHERE id = (SELECT min(id) + 3 FROM response_audit)"
        )
    broken = client.get(f"{API}/response/audit", headers=as_admin).json()
    assert not broken["is_intact"]
    assert broken["broken_at"] == 4


def test_blocklist_address_is_secret(
    client: TestClient, as_admin: Headers, as_analyst: Headers
) -> None:
    assert client.get(f"{API}/response/blocklists", headers=as_analyst).status_code == 403
    url = client.get(f"{API}/response/blocklists", headers=as_admin).json()["ip"]["url"]
    path = url[url.index("/api/") :]
    assert client.get(path).status_code == 200
    assert client.get(path.replace("/default/", "/acme/")).status_code in (403, 404)
    assert client.get(f"{API}/blocklists/default/{'0' * 64}/ip.txt").status_code == 404


# --- rules: ClickHouse gives the same answer as the tests in the files ---


@pytest.mark.parametrize("rule", load(), ids=lambda r: r.code)
def test_rules_in_clickhouse(services: Services, rule: LibraryRule) -> None:
    from app.siem.detections import Rule

    engine = Engine(services.db, services.settings)
    engine.evaluator.lateness = timedelta()  # every event of the test is there already
    now = datetime.now(UTC)
    checked = Rule(
        id=uuid4(), **rule.model_dump(include=set(type(rule).model_fields) & set(Rule.model_fields))
    )
    table = f"{services.db.analytics}.rule_test"
    for wanted, cases in ((True, rule.tests.fires), (False, rule.tests.quiet)):
        for case in cases:
            events = build_events(case, now)
            if len(events) > 1000:
                continue  # covered in memory
            name = f"rule-test-{uuid4()}"
            rows = []
            for event in events:
                for listed in event.get("_lists", []):
                    services.db.insert(
                        f"{services.db.app}.list_entries",
                        [[listed, event["user"].lower(), now - timedelta(days=200), now + timedelta(days=1), "test",
                          "", False, 1]],
                        ["list", "value", "added_at", "expires_at", "origin", "note", "is_deleted", "version"],
                    )  # fmt: skip
                event = {k: v for k, v in event.items() if k != "_lists"}
                row = {**{c: _BLANK[c] for c in COLUMNS}, **event, "event_id": uuid4(), "received_at": now,
                       "source_name": name, "retention_days": 90}  # fmt: skip
                rows.append(as_list(row))
            services.db.insert(
                f"{services.db.analytics}.security_events", rows, COLUMNS, account="ingest"
            )
            engine.evaluator.table = f"(SELECT * FROM {services.db.analytics}.security_events WHERE source_name = '{name}') AS e"
            window = 1440 if checked.logic.type == "first_seen" else checked.logic.window_minutes
            found = engine.evaluator.evaluate(
                checked, now - timedelta(minutes=window * 2 + 30), now
            )
            assert bool(found) is wanted, (table, case)


_BLANK: dict[str, Any] = normalize({}, origin=Origin("x", "x"), event_id=uuid4(),
                                   received_at=datetime.now(UTC), raw="")  # fmt: skip


def test_rules_keep_their_history(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    rule = next(
        r
        for r in client.get(f"{API}/detections", headers=as_admin).json()
        if r["code"] == "ORI-DISC-003"
    )
    fields = ("name", "description", "severity", "is_enabled", "logic", "mitre", "suppress_minutes", "response",
              "confidence", "sources", "false_positives", "investigation", "code")  # fmt: skip
    body = {k: rule[k] for k in fields} | {"severity": "high"}
    assert (
        client.put(f"{API}/detections/{rule['id']}", json=body, headers=as_admin).status_code == 200
    )
    versions = client.get(f"{API}/detections/{rule['id']}/history", headers=as_admin).json()
    assert [(v["version"], v["actor"], v["rule"]["severity"]) for v in versions] == [
        (2, "admin@example.com", "high"), (1, "system", "medium")]  # fmt: skip
    assert services.rules.ensure_builtin() == 0, "a rule that a person changed stays"
    coverage = client.get(f"{API}/detections/coverage", headers=as_admin).json()
    assert sum(t["rules"] > 0 for items in coverage["techniques"].values() for t in items) > 100


# --- behavior ---


def test_behavior_finds_what_is_unusual_and_explains_it(
    client: TestClient, as_analyst: Headers, services: Services
) -> None:
    now = datetime.now(UTC).replace(minute=5)
    events = []
    for day in range(1, 15):
        at = now - timedelta(days=day, hours=1)
        for user in ("bea", "carl"):
            events += [{"action": "logon", "outcome": "success", "user": user, "host": f"pc-{user}", "category": "authentication",
                        "timestamp": at}] * 4  # fmt: skip
            events += [{"action": "connection_allowed", "category": "network", "user": user, "src_ip": f"10.47.0.{len(user)}",
                        "dst_ip": "203.0.113.80", "bytes_out": 5_000_000, "timestamp": at}] * 3  # fmt: skip
        events += [{"action": "process_start", "category": "process", "host": "pc-bea", "process": p, "timestamp": at}
                   for p in ("word.exe", "chrome.exe")]  # fmt: skip
    at = now - timedelta(hours=1)
    events += [{"action": "connection_allowed", "category": "network", "user": "bea", "src_ip": "10.47.0.3", "dst_ip": "203.0.113.90",
                "bytes_out": 900_000_000, "timestamp": at}] * 5  # fmt: skip
    events += [
        {
            "action": "logon",
            "outcome": "failure",
            "user": "bea",
            "host": "pc-bea",
            "category": "authentication",
            "timestamp": at,
        }
    ] * 60
    events += [{"action": "process_start", "category": "process", "host": "pc-bea", "process": p, "user": "bea", "timestamp": at,
                "process_path": f"C:\\Temp\\{p}"} for p in ("word.exe", "odd.exe")]  # fmt: skip
    events += [
        {
            "action": "logon",
            "outcome": "success",
            "user": "carl",
            "host": "pc-carl",
            "category": "authentication",
            "timestamp": at,
        }
    ] * 5
    store(services, events)
    alerts = BehaviorService(services.db, services.settings).analyze(now)
    found = {(a["entity"], a["feature"]): a for a in services.behavior.anomalies(days=2)}
    assert ("bea", "bytes_out") in found
    assert ("bea", "logon_failures") in found
    assert ("pc-bea", "program odd.exe") in found
    assert ("pc-bea", "program word.exe") not in found
    assert not [k for k in found if "carl" in k[0]], "five logons instead of four is normal"
    sent = found[("bea", "bytes_out")]
    assert "4.5 GB bytes sent" in sent["explanation"]
    assert "14 days" in sent["explanation"]
    assert 0 < sent["confidence"] <= 85
    assert [a.user for a in alerts if a.user == "bea"] == ["bea"]
    assert services.behavior.risk("user", "bea") >= 80
    assert BehaviorService(services.db, services.settings).analyze(now) == [], (
        "the same day again is not news"
    )
    reply = client.get(f"{API}/behavior/profile?kind=user&entity=bea", headers=as_analyst).json()
    assert len(reply["days"]) >= 14
    subject = {"kind": "user", "value": "bea"}
    analysis = client.post(f"{API}/hunts/analyze", json=subject, headers=as_analyst).json()
    assert any("Unusual on" in o["text"] for o in analysis["observations"])


# --- threat intelligence, back in time ---


def test_new_indicators_are_searched_in_old_events(
    client: TestClient, as_admin: Headers, services: Services
) -> None:
    old = datetime.now(UTC) - timedelta(days=5)
    store(services, [{"category": "network", "action": "connection_allowed", "src_ip": "10.48.0.4", "host": "pc-4",
                      "dst_ip": "198.51.100.177", "timestamp": old}] * 3)  # fmt: skip
    match_history(services.db)
    item = [{"value": "198.51.100.177", "score": 90, "source": "Feed X"}]
    added = client.post(f"{API}/intel/indicators", json=item, headers=as_admin)
    assert added.status_code in (200, 201), added.text
    alerts = [a for a in match_history(services.db) if a.dst_ip == "198.51.100.177"]
    assert [(a.event_count, a.host, a.threat_score) for a in alerts] == [(3, "pc-4", 90)]
    assert [a for a in match_history(services.db) if a.dst_ip == "198.51.100.177"] == []


# --- hunting and network ---


def test_hunting(client: TestClient, as_analyst: Headers, services: Services) -> None:
    now = datetime.now(UTC)
    span = {
        "start": (now - timedelta(hours=2)).isoformat(),
        "end": (now + timedelta(minutes=5)).isoformat(),
    }
    events = [{"category": "authentication", "action": "logon", "outcome": "failure", "user": f"h{i % 3}", "host": "hunt-1",
               "src_ip": "203.0.113.99", "timestamp": now - timedelta(seconds=3600 - i * 10)} for i in range(30)]  # fmt: skip
    store(services, events)
    hunt = {"range": span, "query": "host:hunt-1"}
    busiest = client.post(f"{API}/hunts/windows", headers=as_analyst,
                          json={**hunt, "group": "src_ip", "minutes": 10, "threshold": 20}).json()  # fmt: skip
    assert [(b["value"], b["most"]) for b in busiest] == [("203.0.113.99", 30)]
    stats = client.post(
        f"{API}/hunts/statistics", json={**hunt, "group": "user"}, headers=as_analyst
    ).json()
    assert (stats["values"], stats["median"]) == (3, 10)
    graph = client.post(f"{API}/hunts/correlate", json=hunt, headers=as_analyst).json()
    assert {n["name"] for n in graph["nodes"]} == {"203.0.113.99", "hunt-1", "h0", "h1", "h2"}
    line = client.post(f"{API}/hunts/timeline", json=hunt, headers=as_analyst).json()
    assert [e["timestamp"] for e in line] == sorted(e["timestamp"] for e in line)
    search = {"name": "Failed on hunt-1", "query": "host:hunt-1 outcome:failure"}
    saved = client.post(f"{API}/hunts/saved", json=search, headers=as_analyst).json()
    assert client.post(f"{API}/hunts/saved", json=search, headers=as_analyst).status_code == 409
    assert (
        client.post(
            f"{API}/hunts/saved", json={"name": "bad", "query": "nofield:1"}, headers=as_analyst
        ).status_code
        == 422
    )
    assert saved["owner"] == "analyst@example.com"
    for _ in range(2):
        client.post(
            f"{API}/hunts/history?matches=30",
            json={"range": span, "query": "host:hunt-1"},
            headers=as_analyst,
        )
    assert [
        h["query"] for h in client.get(f"{API}/hunts/history", headers=as_analyst).json()
    ].count("host:hunt-1") == 1
    for template in client.get(f"{API}/hunts/templates", headers=as_analyst).json():
        query = {"range": span, "query": template["query"].replace("...", "10.0.0.1")}
        assert (
            client.post(f"{API}/logs/search", json=query, headers=as_analyst).status_code == 200
        ), template


def test_network_overview(client: TestClient, as_analyst: Headers, services: Services) -> None:
    now = datetime.now(UTC)
    base = {"category": "network", "action": "connection_allowed", "outcome": "success", "source_type": "flow", "protocol": "tcp",
            "src_ip": "10.49.0.1", "dst_ip": "203.0.113.200", "timestamp": now}  # fmt: skip
    store(
        services,
        [
            {**base, "dst_port": 445, "bytes_out": 1000},
            *[{**base, "dst_port": p, "bytes_out": 10} for p in range(1, 40)],
        ],
    )
    span = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(minutes=5)).isoformat(),
    }
    view = client.get(f"{API}/network/overview", params=span, headers=as_analyst).json()
    assert view["totals"]["connections"] >= 40
    assert ("SMB", "outbound") in {(r["service"], r["direction"]) for r in view["risky"]}
    assert "10.49.0.1" in {s["address"] for s in view["scanners"]}
    links = client.get(
        f"{API}/network/relations", params={**span, "address": "10.49.0.1"}, headers=as_analyst
    ).json()
    assert links["links"][0]["target"] == "203.0.113.200"


def test_metrics_and_posture(client: TestClient, as_analyst: Headers, services: Services) -> None:
    now = datetime.now(UTC)
    span = {"start": (now - timedelta(days=1)).isoformat(), "end": now.isoformat()}
    view = client.get(f"{API}/soc/overview", params=span, headers=as_analyst).json()
    assert view["events_per_second"] > 0
    posture = view["posture"]
    assert posture["score"] == 100 + sum(r["points"] for r in posture["reasons"]) < 100
    assert "203.0.113.44" in {a["name"] for a in view["attackers"]}
    text = client.get("/metrics").text
    assert 'orisoc_http_requests_total{method="GET",route="/soc/overview",status="200"}' in text
    assert "orisoc_databases_up 1.0" in text
    for severity, number in view["open_alerts"].items():
        assert f'orisoc_open_alerts{{severity="{severity}",tenant="default"}} {number}.0' in text
    assert "orisoc_clickhouse_disk_bytes" in text
    assert "10.4" not in text, "no addresses in figures"


# --- reports ---


@pytest.mark.parametrize("kind", ["executive", "technical", "compliance", "assets"])
def test_reports(client: TestClient, as_analyst: Headers, kind: str) -> None:
    now = datetime.now(UTC)
    body = {
        "kind": kind,
        "range": {"start": (now - timedelta(days=7)).isoformat(), "end": now.isoformat()},
    }
    made = client.post(f"{API}/reports", json=body, headers=as_analyst)
    assert made.status_code == 201, made.text
    pdf = client.get(f"{API}/reports/{made.json()['id']}.pdf", headers=as_analyst)
    assert pdf.content.startswith(b"%PDF-")
    assert len(pdf.content) > 5000


def test_schedules(client: TestClient, as_admin: Headers, services: Services) -> None:
    body = {"name": "Every Monday", "kind": "executive", "period": "weekly", "hour": 6}
    assert client.put(f"{API}/reports/schedules", json=body, headers=as_admin).status_code == 200
    schedule = services.reports.schedules()[0]
    assert (schedule.next_run.weekday(), schedule.next_run.hour) == (0, 6)
    assert services.reports.run_due() == []
    later = schedule.next_run + timedelta(minutes=3)
    made = services.reports.run_due(later)
    assert [(r.kind, r.ends_at) for r in made] == [("executive", schedule.next_run)]
    assert services.reports.run_due(later) == []
    assert services.reports.schedules()[0].next_run == schedule.next_run + timedelta(days=7)
    christmas = datetime(2026, 12, 25, 12, tzinfo=UTC)
    assert next_run("monthly", 6, christmas) == datetime(2027, 1, 1, 6, tzinfo=UTC)
    ScheduleInput(name="ok", kind="assets")


# --- inputs ---


class Web(BaseHTTPRequestHandler):
    routes: dict[str, Any] = {}

    def do_GET(self) -> None:
        self._reply()

    do_POST = do_GET

    def _reply(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        found = self.routes.get(self.path.split("?")[0])
        status, headers, body = found(self, self.rfile.read(length)) if found else (404, {}, "")
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def web() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), Web)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_folder_input_follows_growing_and_rotated_files(
    services: Services, make: Any, tmp_path: Path
) -> None:
    runner = make("folder", pattern="*.log")
    log = tmp_path / "import" / "default" / "app.log"
    line = "<38>1 {} web1 sshd 1 - - Failed password for bob from 203.0.113.7 port {} ssh2\n"
    now = datetime.now(UTC).isoformat()
    log.write_text(line.format(now, 1) + line.format(now, 2) + "half a li")
    while runner.step():
        pass
    assert count(services, runner.name) == 2
    with log.open("a") as file:
        file.write("ne\n")
    while runner.step():
        pass
    assert count(services, runner.name) == 3
    log.write_text(
        line.format(now, 77) + line.format(now, 78) + line.format(now, 79) + line.format(now, 80)
    )
    while runner.step():
        pass
    assert count(services, runner.name) == 7, (
        "a new file with the same name starts from the beginning"
    )
    outside = make("folder", folder="../../secrets")
    with pytest.raises(Exception, match="inside the import folder"):
        outside.step()


def test_ftp_input(services: Services, make: Any, tmp_path: Path) -> None:
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import ThreadedFTPServer

    root = tmp_path / "ftp"
    root.mkdir()
    (root / "fw.log").write_text("line one\nline two\n")
    (tmp_path / "secrets" / "default" / "ftp").write_text("pw")
    authorizer = DummyAuthorizer()
    authorizer.add_user("logs", "pw", str(root), perm="elr")
    handler = type("Handler", (FTPHandler,), {"authorizer": authorizer})
    server = ThreadedFTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    runner = make(
        "ftp",
        host="127.0.0.1",
        port=server.address[1],
        username="logs",
        password_file="ftp",
        use_tls=False,
    )
    while runner.step():
        pass
    with (root / "fw.log").open("a") as file:
        file.write("line three\n")
    while runner.step():
        pass
    server.close_all()
    assert count(services, runner.name) == 3


def test_sql_input_reads_each_row_once(
    services: Services, make: Any, admin_settings: Any, tmp_path: Path
) -> None:
    from app.cli.migrate import connect_postgres

    with connect_postgres(admin_settings.model_copy(update={"postgres_db": "orisoc"})) as c:
        c.execute("DROP TABLE IF EXISTS login_audit")
        c.execute(
            "CREATE TABLE login_audit (id serial, at timestamptz DEFAULT now(), username text, message text)"
        )
        c.execute(
            "INSERT INTO login_audit (username, message) SELECT 'u' || i, 'login' FROM generate_series(1, 25) i"
        )
    (tmp_path / "secrets" / "default" / "db").write_text(
        admin_settings.postgres_admin_password.get_secret_value()
    )
    runner = make("sql", engine="postgresql", host=admin_settings.postgres_host, port=admin_settings.postgres_port,
                  database="orisoc", username=admin_settings.postgres_admin_user, password_file="db",
                  table="login_audit", cursor_column="id", use_tls=False, batch=10)  # fmt: skip
    while runner.step():
        pass
    assert count(services, runner.name) == 25
    runner.step()
    assert count(services, runner.name) == 25
    for table in ("a; DROP TABLE x", "a b", '"x"'):
        with pytest.raises(BadRequestError):
            InputService.checked(InputData(name="bad", kind="sql", settings={
                "engine": "mysql", "host": "h", "database": "d", "username": "u", "password_file": "p",
                "table": table, "cursor_column": "id"}))  # fmt: skip


def test_elasticsearch_input_with_equal_times(services: Services, make: Any, web: str) -> None:
    start = datetime.now(UTC) - timedelta(minutes=10)
    documents = [
        {"_id": f"d{i}", "at": (start + timedelta(seconds=i // 4)).isoformat()} for i in range(30)
    ]

    def search(request: Any, body: bytes) -> tuple[int, dict[str, str], Any]:
        if request.headers.get("Authorization") != "Bearer good":
            return 401, {}, {}
        asked = json.loads(body)
        since = asked["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"]
        hits = [d for d in documents if d["at"] >= since][: asked["size"]]
        return 200, {}, {"hits": {"hits": [{"_id": d["_id"], "sort": [d["at"]],
                         "_source": {"@timestamp": d["at"], "message": d["_id"]}} for d in hits]}}  # fmt: skip

    Web.routes["/logs-*/_search"] = search
    runner = make("elasticsearch", url=web, index="logs-*", batch=10, auth_file="token")
    for _ in range(8):
        runner.step()
    assert count(services, runner.name) == 30
    refused = make("elasticsearch", url=web, index="logs-*")
    with pytest.raises(Exception, match="HTTP 401"):
        refused.step()
    missing = make("elasticsearch", url=web, index="logs-*", auth_file="nothing")
    with pytest.raises(Exception, match="no credential named nothing"):
        missing.step()


def test_http_input_and_cmdb(services: Services, make: Any, web: str) -> None:
    items = [{"id": 1, "event": "a"}, {"id": 2, "event": "b"}]
    Web.routes["/events"] = lambda *_: (200, {}, {"data": {"items": items}})
    runner = make("http", url=f"{web}/events", items="data.items", id_field="id")
    runner.step()
    items.append({"id": 3, "event": "c"})
    runner.step()
    assert count(services, runner.name) == 3
    Web.routes["/cmdb"] = lambda *_: (
        200,
        {},
        {"result": [{"host": {"name": "erp-01"}, "managed_by": "ERP team"}]},
    )
    inventory = make(
        "cmdb",
        url=f"{web}/cmdb",
        items="result",
        mapping={"name": "host.name", "owner": "managed_by"},
    )
    inventory.step()
    assert services.assets.page(search="erp-01").assets[0].owner == "ERP team"


def test_taxii_and_indicator_lists(services: Services, make: Any, web: str) -> None:
    def indicator(number: int, **more: Any) -> dict[str, Any]:
        return {"type": "indicator", "id": f"indicator--{number}", "pattern_type": "stix", "confidence": 88,
                "pattern": f"[ipv4-addr:value = '198.51.100.{number}']", "name": "C2", **more}  # fmt: skip

    asked: list[str] = []

    def objects(request: Any, _: bytes) -> tuple[int, dict[str, str], Any]:
        asked.append(request.path)
        assert request.headers["Accept"] == "application/taxii+json;version=2.1"
        if "next=p2" in request.path:
            return (
                200,
                {"X-TAXII-Date-Added-Last": "2026-12-25T10:00:00Z"},
                {"objects": [indicator(211), {"type": "malware"}]},
            )
        return 200, {}, {"more": True, "next": "p2", "objects": [indicator(210)]}

    Web.routes["/api1/collections/abc/objects/"] = objects
    runner = make("taxii", url=f"{web}/api1", collection="abc")
    assert runner.step()
    assert not runner.step()
    rows = services.db.query(f"SELECT value, score FROM {services.db.app}.indicators FINAL WHERE source = {{s:String}} "
                             "ORDER BY value", {"s": runner.name}, account="rw").rows  # fmt: skip
    assert rows == [("198.51.100.210", 88), ("198.51.100.211", 88)]
    runner.step()
    assert "added_after=2026-12-25" in asked[-1]
    Web.routes["/feed.csv"] = lambda *_: (
        200,
        {},
        '# comment\n"198.51.100.220",bad\nevil-feed.example,x\nnot a value\n',
    )
    feed = make("indicator_list", url=f"{web}/feed.csv")
    feed.step()
    values = {r[0] for r in services.db.query(f"SELECT value FROM {services.db.app}.indicators FINAL WHERE source = {{s:String}}",
                                              {"s": feed.name}, account="rw").rows}  # fmt: skip
    assert values == {"198.51.100.220", "evil-feed.example"}


def test_an_unchanged_indicator_list_does_not_expire() -> None:
    from app.siem.inputs.feeds import IndicatorListInput

    sent: list[str] = []

    def reply(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers.get("If-None-Match", ""))
        return httpx.Response(
            304 if sent[-1] else 200, headers={"ETag": '"1"'}, text="evil.example\n"
        )

    settings = IndicatorListInput.Settings(url="https://feed.example/list", valid_days=7)
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        feed = IndicatorListInput(settings, SimpleNamespace(client=client, secret=lambda _: ""))  # type: ignore[arg-type]
        first = feed.fetch({})
        assert len(first.records) == 1
        assert feed.fetch(first.position).records == []
        old = {**first.position, "read_at": first.position["read_at"] - 4 * 86_400}
        assert len(feed.fetch(old).records) == 1
    assert sent == ["", '"1"', ""]


def test_a_repeated_round_stores_nothing_twice(
    services: Services, make: Any, tmp_path: Path
) -> None:
    """The service can stop between storing the events and storing its position."""
    (tmp_path / "import" / "default" / "x.log").write_text("one\ntwo\n")
    runner = make("folder", pattern="x.log")
    runner.step()
    services.pg.run("UPDATE inputs SET position = '{}' WHERE id = %s", [runner.id])
    runner.step()
    assert count(services, runner.name) == 2


def test_input_api(client: TestClient, as_admin: Headers, as_analyst: Headers) -> None:
    kinds = {k["kind"] for k in client.get(f"{API}/inputs/catalog", headers=as_analyst).json()}
    assert kinds == set(INPUTS)
    assert len(kinds) == 13
    body = {
        "name": "Queue",
        "kind": "kafka",
        "settings": {"brokers": ["kafka:9092"], "topic": "logs"},
    }
    assert client.post(f"{API}/inputs", json=body, headers=as_analyst).status_code == 403
    made = client.post(f"{API}/inputs", json=body, headers=as_admin)
    assert made.status_code == 201, made.text
    body["settings"] = {"brokers": [], "topic": "logs"}
    assert (
        client.post(f"{API}/inputs", json={**body, "name": "Bad"}, headers=as_admin).status_code
        == 400
    )
    assert client.delete(f"{API}/inputs/{made.json()['id']}", headers=as_admin).status_code == 204


def test_routing_api(client: TestClient, as_admin: Headers, services: Services) -> None:
    rule = {"name": "Drop noise", "query": 'source_name:"Routing test" noise', "action": "drop"}
    made = client.post(f"{API}/routing", json=rule, headers=as_admin)
    assert made.status_code == 201, made.text
    services.pipeline.refresh(force=True)
    now = datetime.now(UTC)
    source = Source("Routing test")
    services.pipeline.store(
        [Incoming(t, now, source=source) for t in ("noise here", "signal")], uuid4()
    )
    assert count(services, "Routing test") == 1
    assert client.delete(f"{API}/routing/{made.json()['id']}", headers=as_admin).status_code == 204
    services.pipeline.refresh(force=True)


def test_collector_receives_flows_and_traps(
    client: TestClient, as_admin: Headers, tmp_path: Path, services: Services
) -> None:
    from tests.integration.test_siem import RunningCollector, collector_settings, wait_for
    from tests.unit.test_flows_and_routing import trap_v2

    seconds = int(time.time())
    header = struct.pack("!HHIIIIBBH", 5, 1, 100_000, seconds, 0, 1, 0, 0, 0)
    record = struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", socket.inet_aton("10.50.0.1"), socket.inet_aton("203.0.113.7"),
                         b"\0" * 4, 1, 2, 10, 5000, 90_000, 95_000, 51515, 443, 0, 27, 6, 0, 0, 0, 24, 24, 0)  # fmt: skip
    with RunningCollector(collector_settings(tmp_path)) as collector:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(header + record, ("127.0.0.1", collector.packet_ports[0]))
            udp.sendto(b"rubbish", ("127.0.0.1", collector.packet_ports[0]))
            udp.sendto(trap_v2(), ("127.0.0.1", collector.packet_ports[2]))

        def found(query: str) -> int:
            where = f"SELECT count() FROM {services.db.analytics}.security_events WHERE {query}"
            return int(services.db.query(where).rows[0][0])

        wait_for(
            lambda: found("source_type = 'flow' AND src_ip = '10.50.0.1' AND bytes_out = 5000") == 1
        )
        wait_for(lambda: found("source_type = 'snmp_trap' AND src_ip = '10.0.9.9'") == 1)
        assert collector.stats["packets_refused"] == 1


def test_settings_are_simulation_by_default() -> None:
    assert Settings.model_fields["response_mode"].default == "simulation"
