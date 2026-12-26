"""Check a running stack from the outside, through nginx, like a browser would.

Usage: python scripts/smoke_test.py [base URL]
Needs only the standard library. Uses the demo users from .env.example, and sends syslog to
SYSLOG_ADDRESS (default 127.0.0.1:5514).
"""

import os
import secrets
import socket
import struct
import sys
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from client import call, check, finish, sign_in, wait_for


def check_security(admin: str, analyst: str, viewer: str) -> None:
    now = datetime.now(UTC)
    span = {"start": (now - timedelta(hours=24)).isoformat(),
            "end": (now + timedelta(minutes=10)).isoformat()}  # fmt: skip

    def search(query: str) -> Any:
        return call(
            "POST", "/api/v1/logs/search", {"range": span, "query": query}, analyst
        )[1]

    def alerts(text: str) -> Any:
        path = f"/api/v1/alerts?search={urllib.parse.quote(text)}"
        return call("GET", path, token=analyst)[1].get("alerts", [])

    # A new address each time, so that the test can run again.
    address, host = (
        f"198.51.100.{secrets.randbelow(250) + 1}",
        f"smoke-{secrets.token_hex(4)}",
    )
    server, port = os.environ.get("SYSLOG_ADDRESS", "127.0.0.1:5514").rsplit(":", 1)
    with socket.create_connection((server, int(port)), timeout=10) as tcp:
        for i in range(12):
            stamp = (datetime.now(UTC) - timedelta(seconds=12 - i)).isoformat()
            text = f"Failed password for root from {address} port {40000 + i} ssh2"
            tcp.sendall(f"<38>1 {stamp} {host} sshd {i} - - {text}\n".encode())
    page = wait_for("syslog can be searched",
                    lambda: (p := search(f"host:{host}")).get("total") == 12 and p, 30)  # fmt: skip
    row = page["rows"][0] if page else {}
    check("syslog is parsed", (row.get("action"), row.get("outcome"), row.get("src_ip"))
          == ("logon", "failure", address), row)  # fmt: skip
    found = wait_for("failed logons raise an alert", lambda: alerts(address))
    if found:
        path = f"/api/v1/alerts/{found[0]['id']}"
        status, reply = call("POST", f"{path}/summary", {}, analyst)
        shown = status == 200 and "SELECT" in reply["findings"][0]["sql"]
        check("a summary shows its queries", shown,
              reply)  # fmt: skip
        status, reply = call(
            "PATCH", path, {"status": "resolved", "note": "Smoke test"}, analyst
        )
        check("an alert can be closed", status == 200 and reply["closed_at"], reply)
    demo = wait_for("the simulated intrusion is found",
                    lambda: alerts("Successful logon after brute force: 203.0.113.45"))  # fmt: skip
    check(
        "its severity is critical",
        bool(demo) and demo[0]["severity"] == "critical",
        demo,
    )

    source = {"name": f"Smoke {host}", "transport": "http", "parser": "auto"}
    status, created = call("POST", "/api/v1/sources", source, admin)
    check("admin can add a log source", status == 201, created)
    if status == 201:
        status, reply = call(
            "POST", "/api/v1/logs", {"message": "hello", "host": host}, created["key"]
        )
        check("logs arrive over HTTP", status == 200 and reply["received"] == 1, reply)
        status, _ = call(
            "DELETE", f"/api/v1/sources/{created['source']['id']}", token=admin
        )
        check("admin can delete a log source", status == 204, status)
    status, _ = call(
        "POST", "/api/v1/logs", {"message": "x"}, "ori_default." + "0" * 40
    )
    check("logs without a valid key are refused", status == 401, status)
    status, _ = call("GET", "/api/v1/alerts", token=viewer)
    check("viewer cannot open alerts", status == 403, status)
    question = {"question": "Failed logons by source IP in the last 24 hours"}
    status, reply = call("POST", "/api/v1/assistant/ask", question, analyst)
    check(
        "assistant answers about security",
        reply.get("status") == "answered" and reply["rows"],
        reply,
    )


def check_integrations(admin: str, analyst: str, viewer: str) -> None:
    """Catalog, credentials, connection test, webhook, event collector and the assistant."""
    word = f"smoke{secrets.token_hex(5)}"

    status, reply = call("GET", "/api/v1/integrations/catalog", token=admin)
    check(
        "the catalog lists products",
        status == 200 and len(reply["entries"]) > 350,
        reply,
    )
    status, _ = call("GET", "/api/v1/integrations", token=viewer)
    check("viewer cannot open integrations", status == 403, status)

    secret = secrets.token_hex(12)
    path = f"/api/v1/credentials/{word}"
    status, _ = call("PUT", path, {"value": secret, "description": "Smoke test"}, admin)
    check("a credential can be stored", status in (200, 201), status)
    status, reply = call("GET", "/api/v1/credentials", token=admin)
    kept = status == 200 and any(c["name"] == word for c in reply)
    check("nobody can read it again", kept and secret not in str(reply), status)
    call("DELETE", path, token=admin)

    # Nothing listens there, so the service "inputs" has to say that in words.
    body = {"kind": "http", "settings": {"url": "http://127.0.0.1:9/x", "auth": "none"}}
    status, reply = call("POST", "/api/v1/inputs/test", body, admin)
    test = f"/api/v1/inputs/tests/{reply.get('id')}"
    result = wait_for("a connection can be tested", lambda: (
        r := call("GET", test, token=admin)[1]).get("result") and r, 40)  # fmt: skip
    said = (
        bool(result)
        and result["status"] == "failed"
        and "answer" in str(result["result"])
    )
    check("the test names the problem", said, result)

    source = {"name": f"Hook {word}", "transport": "http", "parser": "auto"}
    status, created = call("POST", "/api/v1/sources", source, admin)
    if status == 201:
        event = {"message": f"{word} webhook", "host": word}
        status, reply = call("POST", f"/api/v1/hooks/{created['key']}", event)
        check("a webhook is received", status == 200, reply)
        status, reply = call("POST", "/services/collector/event", {"event": event},
                             headers={"Authorization": f"Splunk {created['key']}"})  # fmt: skip
        check(
            "the event collector answers",
            status == 200 and reply.get("code") == 0,
            reply,
        )
        now = datetime.now(UTC)
        search = {"range": {"start": (now - timedelta(hours=1)).isoformat(),
                            "end": (now + timedelta(minutes=10)).isoformat()},
                  "query": f"host:{word}"}  # fmt: skip
        wait_for("both can be searched", lambda: call(
            "POST", "/api/v1/logs/search", search, analyst)[1].get("total") == 2, 30)  # fmt: skip
        call("DELETE", f"/api/v1/sources/{created['source']['id']}", token=admin)

    question = {
        "question": "Show me all suspicious login activities from the last 24 hours"
    }
    status, reply = call(
        "POST", "/api/v1/assistant/conversations?wait=60", question, analyst
    )
    answer = reply["messages"][-1]["answer"] if status == 201 else {}
    events = [e for item in answer.get("evidence", []) for e in item["events"]]
    good = answer.get("status") == "done" and events
    check("the assistant answers with evidence", good, reply)
    named = all(e["id"] and e["timestamp"] and e["source"] for e in events)
    check(
        "its events have an id, a time and a source", bool(events) and named, events[:1]
    )
    refs = {e["ref"] for e in answer.get("evidence", [])}
    facts = [s for s in answer.get("statements", []) if s["kind"] == "fact"]
    check(
        "each fact names its evidence",
        bool(facts) and all(set(f["refs"]) & refs for f in facts),
    )
    if status == 201:
        own = f"/api/v1/assistant/conversations/{reply['id']}"
        check(
            "others cannot read a conversation", call("GET", own, token=admin)[0] == 404
        )
        call("DELETE", own, token=analyst)
    status, reply = call("GET", "/api/v1/chains", token=analyst)
    check("alerts are joined into attack chains", status == 200 and bool(reply), reply)
    status, reply = call("GET", "/api/v1/ai/policy", token=admin)
    closed = status == 200 and not (reply["share_events"] or reply["share_alerts"])
    check("hosted models get no events by default", closed, reply)


def check_operations(admin: str, analyst: str, viewer: str) -> None:
    """Flows, cases, assets, response, behavior, network, hunting, reports and roles."""
    now = datetime.now(UTC)
    span = {"start": (now - timedelta(hours=24)).isoformat(),
            "end": (now + timedelta(minutes=10)).isoformat()}  # fmt: skip
    period = urllib.parse.urlencode(span)

    def get(path: str, token: str = analyst) -> Any:
        return call("GET", f"/api/v1{path}", token=token)[1]

    def post(path: str, body: Any, token: str = analyst) -> tuple[int, Any]:
        return call("POST", f"/api/v1{path}", body, token)

    # One NetFlow version 5 packet, as a router would send it.
    source = f"10.77.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
    seconds = int(time.time())
    packet = struct.pack("!HHIIIIBBH", 5, 1, 100_000, seconds, 0, 1, 0, 0, 0) + struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH", socket.inet_aton(source), socket.inet_aton("203.0.113.7"),
        bytes(4), 1, 2, 10, 4321, 90_000, 95_000, 51515, 443, 0, 27, 6, 0, 0, 0, 24, 24, 0,
    )  # fmt: skip
    server, port = os.environ.get("FLOW_ADDRESS", "127.0.0.1:2055").rsplit(":", 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.sendto(packet, (server, int(port)))
    query = {"range": span, "query": f"source_type:flow src_ip:{source}"}
    wait_for(
        "NetFlow can be searched",
        lambda: post("/logs/search", query)[1].get("total") == 1,
        30,
    )

    found = get("/alerts?search=203.0.113.45&sort=risk&page_size=100")["alerts"]
    title = "Successful logon after brute force: 203.0.113.45"
    alert = next((a for a in found if a["title"] == title), None)
    check(
        "alerts have a risk score with reasons",
        bool(alert and alert["risk_reasons"]),
        found[:1],
    )
    case = get(f"/cases/by-alert/{alert['id']}") if alert else None
    if alert and not case:
        status, case = post(
            "/cases", {"title": "Smoke test", "alert_ids": [alert["id"]]}
        )
        check("a case can be opened", status == 201, case)
    if case:
        status, reply = post(f"/cases/{case['id']}/analysis", {})
        named = status == 200 and all(o["events"] for o in reply["observations"])
        check("an analysis names the events it rests on", named, reply)
        action = {"kind": "block_ip", "target": "203.0.113.45", "reason": "Smoke test",
                  "case_id": case["id"]}  # fmt: skip
        status, reply = post("/response/actions", action)
        simulated = (
            status == 201
            and reply["mode"] == "simulation"
            and reply["status"] == "done"
        )
        check("a response action is simulated", simulated, reply)
        status, reply = post("/response/actions", action, viewer)
        check("viewer cannot ask for an action", status == 403, reply)
        status, reply = post(f"/cases/{case['id']}/report", {})
        pdf = (
            call("GET", f"/api/v1/reports/{reply['id']}.pdf", token=analyst)[1]
            if status == 201
            else b""
        )
        check("a case report is a PDF", isinstance(pdf, bytes), pdf)
    check(
        "the audit chain is intact",
        get("/response/audit", admin).get("is_intact") is True,
    )

    status, reply = post(
        "/assets/import?source=smoke", "name,kind,owner\nsmoke-asset,server,Tests\n"
    )
    check("assets can be imported", status == 200 and not reply["errors"], reply)
    check(
        "assets have a risk score",
        get("/assets?search=web01")["assets"][0]["risk_score"] > 0,
    )
    network = get(f"/network/overview?{period}")
    check(
        "the network page has traffic", network["totals"]["connections"] > 100, network
    )
    graph = post("/hunts/correlate", {"range": span, "query": "src_ip:203.0.113.45"})[1]
    check("hunting connects names", len(graph.get("edges", [])) > 2, graph)
    wait_for("unusual behavior is found", lambda: get("/behavior/anomalies"), 180)
    coverage = get("/detections/coverage")
    covered = sum(
        t["rules"] > 0 for items in coverage["techniques"].values() for t in items
    )
    check("rules cover ATT&CK techniques", covered > 100, covered)
    overview = get(f"/soc/overview?{period}")
    check(
        "the overview has a posture", 0 <= overview["posture"]["score"] < 100, overview
    )
    services = {s["service"]: s["is_healthy"] for s in get("/soc/services", admin)}
    expected = {"collector", "detector", "inputs"}
    check(
        "all services report",
        expected <= services.keys() and all(services.values()),
        services,
    )
    status, _ = call("GET", "/metrics")
    check(
        "figures for Prometheus are not public",
        status == 200 and "orisoc_" not in str(_),
        _,
    )


def main() -> int:
    status, page = call("GET", "/")
    check("web page is served", status == 200 and '<div id="root">' in str(page), page)
    admin, analyst, viewer = sign_in("admin"), sign_in("analyst"), sign_in("viewer")

    # The seed job runs next to the API, so the data can arrive a little later.
    deadline = time.time() + 120
    while time.time() < deadline:
        _, datasets = call("GET", "/api/v1/datasets", token=analyst)
        if any(d["name"] == "demo-telemetry" and d["loaded"] for d in datasets):
            break
        time.sleep(2)

    end = datetime.now(UTC)
    span = {"start": (end - timedelta(days=30)).isoformat(), "end": end.isoformat()}
    query = "&".join(f"{k}={v.replace('+', '%2B')}" for k, v in span.items())
    status, reply = call("GET", f"/api/v1/dashboard/overview?{query}", token=viewer)
    kpis = {k["metric"]: k["value"] for k in reply.get("kpis", [])}
    check("dashboard has sample data", (kpis.get("events") or 0) > 10_000, reply)

    status, reply = call("POST", "/api/v1/events/search", {"range": span}, analyst)
    check(
        "event explorer returns rows", status == 200 and len(reply["rows"]) == 50, reply
    )
    status, _ = call("POST", "/api/v1/events/search", {"range": span}, viewer)
    check("viewer cannot open the explorer", status == 403, status)

    event = {"event_name": "page_viewed", "timestamp": end.isoformat(), "source": "smoke-test",
             "user_id": "smoke", "session_id": "smoke",
             "properties": {"path": "/smoke"}}  # fmt: skip
    batch = {"events": [event, {"bad": 1}]}
    status, reply = call("POST", "/api/v1/ingest/events", batch, analyst)
    check("import stores good and reports bad records",
          (reply.get("accepted"), reply.get("rejected")) == (1, 1), reply)  # fmt: skip

    def ask(question: str) -> Any:
        return call("POST", "/api/v1/assistant/ask", {"question": question}, analyst)[1]

    reply = ask("Revenue by country in the last 30 days")
    check(
        "assistant answers with SQL",
        reply.get("status") == "answered" and reply["rows"],
        reply,
    )
    check("assistant asks back", ask("Top customers").get("status") == "clarification")
    check(
        "assistant refuses to change data",
        ask("Delete all events").get("status") == "refused",
    )

    check_security(admin, analyst, viewer)
    check_operations(admin, analyst, viewer)
    check_integrations(admin, analyst, viewer)

    status, reply = call("GET", "/api/v1/audit?action=assistant.ask", token=admin)
    check("actions are in the audit log", status == 200 and reply["total"] >= 3, reply)
    status, _ = call("GET", "/api/v1/audit")
    check("audit log needs a session", status == 401, status)
    statuses = [call("POST", "/api/v1/auth/token", {"email": "nobody", "password": ""})[0]
                for _ in range(60)]  # fmt: skip
    check("nginx slows down password guessing", 429 in statuses, set(statuses))

    return finish()


if __name__ == "__main__":
    sys.exit(main())
