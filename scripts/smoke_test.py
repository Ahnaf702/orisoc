"""Check a running stack from the outside, through nginx, like a browser would.

Usage: python scripts/smoke_test.py [base URL]
Needs only the standard library. Uses the demo users from .env.example, and sends syslog to
SYSLOG_ADDRESS (default 127.0.0.1:5514).
"""

import json
import os
import secrets
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
PASSWORD = os.environ.get("DEMO_PASSWORD", "eventscope-demo")
failures = 0


def call(method: str, path: str, body: Any = None, token: str = "") -> tuple[int, Any]:
    request = urllib.request.Request(BASE + path, method=method)  # noqa: S310
    if body is not None:
        request.data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            text, status = response.read().decode(), response.status
    except urllib.error.HTTPError as error:
        text, status = error.read().decode(), error.code
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def check(name: str, passed: bool, detail: Any = "") -> None:
    global failures
    failures += not passed
    print(f"{'ok  ' if passed else 'FAIL'} {name}{'' if passed else f': {str(detail)[:300]}'}")


def sign_in(user: str) -> str:
    body = {"email": f"{user}@example.com", "password": PASSWORD}
    status, reply = call("POST", "/api/v1/auth/token", body)
    check(f"{user} can sign in", status == 200, reply)
    return reply["access_token"] if status == 200 else ""


def wait_for(name: str, read: Any, seconds: int = 150) -> Any:
    """Repeat until the result is not empty. Collection and detection take a moment."""
    deadline = time.time() + seconds
    result = read()
    while not result and time.time() < deadline:
        time.sleep(2)
        result = read()
    check(name, bool(result), result)
    return result


def check_security(admin: str, analyst: str, viewer: str) -> None:
    now = datetime.now(UTC)
    span = {"start": (now - timedelta(hours=24)).isoformat(),
            "end": (now + timedelta(minutes=10)).isoformat()}  # fmt: skip

    def search(query: str) -> Any:
        return call("POST", "/api/v1/logs/search", {"range": span, "query": query}, analyst)[1]

    def alerts(text: str) -> Any:
        path = f"/api/v1/alerts?search={urllib.parse.quote(text)}"
        return call("GET", path, token=analyst)[1].get("alerts", [])

    # A new address each time, so that the test can run again.
    address, host = f"198.51.100.{secrets.randbelow(250) + 1}", f"smoke-{secrets.token_hex(4)}"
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
        status, reply = call("PATCH", path, {"status": "resolved", "note": "Smoke test"}, analyst)
        check("an alert can be closed", status == 200 and reply["closed_at"], reply)
    demo = wait_for("the simulated intrusion is found",
                    lambda: alerts("Successful logon after brute force: 203.0.113.45"))  # fmt: skip
    check("its severity is critical", bool(demo) and demo[0]["severity"] == "critical", demo)

    source = {"name": f"Smoke {host}", "transport": "http", "parser": "auto"}
    status, created = call("POST", "/api/v1/sources", source, admin)
    check("admin can add a log source", status == 201, created)
    if status == 201:
        status, reply = call(
            "POST", "/api/v1/logs", {"message": "hello", "host": host}, created["key"]
        )
        check("logs arrive over HTTP", status == 200 and reply["received"] == 1, reply)
        status, _ = call("DELETE", f"/api/v1/sources/{created['source']['id']}", token=admin)
        check("admin can delete a log source", status == 204, status)
    status, _ = call("POST", "/api/v1/logs", {"message": "x"}, "esl_" + "0" * 40)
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
    check("event explorer returns rows", status == 200 and len(reply["rows"]) == 50, reply)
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
    check("assistant answers with SQL", reply.get("status") == "answered" and reply["rows"], reply)
    check("assistant asks back", ask("Top customers").get("status") == "clarification")
    check("assistant refuses to change data", ask("Delete all events").get("status") == "refused")

    check_security(admin, analyst, viewer)

    status, reply = call("GET", "/api/v1/audit?action=assistant.ask", token=admin)
    check("actions are in the audit log", status == 200 and reply["total"] >= 3, reply)
    status, _ = call("GET", "/api/v1/audit")
    check("audit log needs a session", status == 401, status)

    print("All checks passed." if not failures else f"{failures} checks failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
