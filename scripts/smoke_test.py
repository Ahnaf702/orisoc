"""Check a running stack from the outside, through nginx, like a browser would.

Usage: python scripts/smoke_test.py [base URL]
Needs only the standard library. Uses the demo users from .env.example.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
PASSWORD = os.environ.get("DEMO_PASSWORD", "eventscope-demo")
failures = 0


def call(method: str, path: str, body: Any = None, token: str = "") -> tuple[int, Any]:
    request = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        request.data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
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
             "user_id": "smoke", "session_id": "smoke", "properties": {"path": "/smoke"}}  # fmt: skip
    status, reply = call("POST", "/api/v1/ingest/events", {"events": [event, {"bad": 1}]}, analyst)
    check("import stores good and reports bad records",
          (reply.get("accepted"), reply.get("rejected")) == (1, 1), reply)  # fmt: skip

    def ask(question: str) -> Any:
        return call("POST", "/api/v1/assistant/ask", {"question": question}, analyst)[1]

    reply = ask("Revenue by country in the last 30 days")
    check("assistant answers with SQL", reply.get("status") == "answered" and reply["rows"], reply)
    check("assistant asks back", ask("Top customers").get("status") == "clarification")
    check("assistant refuses to change data", ask("Delete all events").get("status") == "refused")

    status, reply = call("GET", "/api/v1/audit?action=assistant.ask", token=admin)
    check("actions are in the audit log", status == 200 and reply["total"] >= 3, reply)
    status, _ = call("GET", "/api/v1/audit")
    check("audit log needs a session", status == 401, status)

    print("All checks passed." if not failures else f"{failures} checks failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
