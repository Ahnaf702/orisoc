"""A bank that does not exist, through the API: payments, lists, totals, holds, playbooks and reviews.

Usage: python3 scripts/bank_example.py [http://127.0.0.1:8080]      needs the demo users

Each step prints its request, so this is also an example for your own programs. Every person,
account, card number and amount is invented. The card number is the one that test systems use.
Run it on a demo only: it adds log sources, rules stay as they are, and nothing leaves OriSOC.
docs/API_EXAMPLES.md explains the steps.
"""

import json
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import client
from client import call, check, sign_in, wait_for

NOW = datetime.now(UTC)
DAY = (NOW - timedelta(minutes=30)).date().isoformat()
SOURCE = "Core banking (example)"


def ask(method: str, path: str, token: str, body: Any = None, expect: int = 0) -> Any:
    status, reply = call(method, f"/api/v1{path}", body, token)
    good = status == expect if expect else 200 <= status < 300
    print(f"     {method} {path}" + (f"\n       {json.dumps(body)[:200]}" if body else ""))
    if not good:
        check(f"{method} {path}", False, (status, reply))
    return reply


def event(kind: str, minutes: float, number: int, **values: Any) -> dict[str, Any]:
    return {
        "bank_event": kind, "system": "core_banking", "time": (NOW - timedelta(minutes=minutes)).isoformat(),
        "sequence": number, "business_date": DAY, "currency": "BDT", "branch": "Dhaka 1", "channel": "branch",
        **values,
    }  # fmt: skip


def payments() -> list[dict[str, Any]]:
    """An ordinary morning, and then somebody who approves the payment that they entered."""
    found = []
    for n in range(1, 41):
        kind = "payment.created" if n % 2 else "payment.approved"
        found.append(event(kind, 90 - n, n, transaction=f"T-{(n + 1) // 2:04}", amount=str(1000 + n * 7),
                           user="nadia" if n % 2 else "tareq", account=f"1000{n % 7}", to_account=f"2000{n % 5}",
                           initiator="nadia", src_ip="10.20.0.15"))  # fmt: skip
    found += [
        event("limit.changed", 22, 41, user="sohel", object="daily limit", old_value="100000", new_value="5000000",
              src_ip="10.20.0.77"),
        event("beneficiary.added", 20, 42, user="sohel", beneficiary="B-77", account="10003"),
        event("payment.created", 18, 43, transaction="T-0099", amount="4800000", user="sohel", account="10003",
              to_account="B-77", initiator="sohel", card="4111111111111111"),
        event("payment.approved", 16, 44, transaction="T-0099", amount="4800000", user="sohel", account="10003",
              to_account="B-77", initiator="sohel"),
        # Number 45 is missing on purpose: the day is not complete.
        event("audit.stopped", 12, 46, user="sohel", reason_code="maintenance"),
    ]  # fmt: skip
    return found


def main() -> int:
    admin, analyst = sign_in("admin"), sign_in("analyst")
    if not admin or not analyst:
        return 1

    print("\n1. A log source for payments, and its records")
    key = ask(
        "POST", "/sources", admin, {"name": SOURCE, "transport": "http", "parser": "banking"}
    ).get("key", "")
    records = payments()
    status, reply = call("POST", "/api/v1/logs", records, headers={"X-OriSOC-Key": key})
    check("the records were taken", status in (200, 202), reply)
    found = wait_for("payments can be searched", lambda: call("POST", "/api/v1/logs/search", {
        "range": {"start": (NOW - timedelta(hours=3)).isoformat(), "end": (NOW + timedelta(hours=1)).isoformat()},
        "query": f'source_name:"{SOURCE}"'}, analyst)[1].get("rows"))  # fmt: skip
    check("the card number is stored nowhere", "4111111111111111" not in json.dumps(found))

    print("\n2. Is the day complete?")
    ask("PUT", "/completeness/plans", admin, {"source": SOURCE, "timezone": "Asia/Dhaka", "mandatory": ["fields.transaction"],
                                              "owner": "admin@example.com"})  # fmt: skip
    ask("POST", "/completeness/claims", admin, {"source": SOURCE, "business_date": DAY, "records": 46, "first_number": 1,
                                                "last_number": 46, "currency": "BDT"})  # fmt: skip
    day = ask("POST", "/completeness/check", admin, {"source": SOURCE, "business_date": DAY})
    print(f"       -> {json.dumps([(d['status'], d['figures'].get('gaps')) for d in day])}")
    check(
        "the missing number 45 is found",
        any([45, 45] in d["figures"].get("gaps", []) for d in day),
        day,
    )

    print("\n3. A list that a rule can ask for")
    ask(
        "POST",
        "/lists",
        admin,
        {"name": "watched_staff", "description": "Accounts under review", "take": "user"},
    )
    ask(
        "POST",
        "/lists/watched_staff/entries",
        admin,
        {"values": ["sohel"], "note": "Review 7", "hours": 720},
    )

    print("\n4. The alert, a case with a task, and a draft")

    def alerts() -> Any:
        return call("GET", "/api/v1/alerts?search=sohel&page_size=50", None, analyst)[1].get(
            "alerts"
        )

    raised = wait_for("the rules raise an alert", alerts, 240)
    if raised:
        case = ask("POST", "/cases", analyst, {"title": "Payment approved by the person who entered it",
                   "description": "Example", "assignee": "analyst@example.com", "alert_ids": [a["id"] for a in raised[:5]]})  # fmt: skip
        ask("POST", f"/cases/{case['id']}/tasks", analyst, {"title": "Call the branch manager", "assignee": "analyst@example.com",
                                                            "due_at": (NOW + timedelta(hours=4)).isoformat()})  # fmt: skip
        draft = ask("POST", "/assistant/workflows/triage", analyst, {"alert": raised[0]["id"]})
        print(f"       -> {draft['content']['summary'][:200]}")
        ask("POST", f"/assistant/drafts/{draft['id']}/decision", analyst, {"status": "accepted"})

    print("\n5. Keep the events, also when their retention is over")
    hold = ask("POST", "/evidence/holds", admin, {"name": f"Payment T-0099 {NOW:%H%M%S}", "reason": "Internal investigation",
               "reference": "INV-7", "query": f'source_name:"{SOURCE}" user:sohel',
               "start": (NOW - timedelta(hours=3)).isoformat(), "end": NOW.isoformat()})  # fmt: skip
    if hold.get("id"):
        verdict = ask("POST", f"/evidence/holds/{hold['id']}/verify", admin)
        check("the copies are intact", verdict["is_intact"], verdict)

    print("\n6. A playbook: a question first, then an action in simulation")
    book = ask("POST", "/playbooks", analyst, {"name": "Suspicious approval", "playbook": {
        "description": "Calls the branch before an account is locked.", "start": "ask",
        "trigger": {"rules": [], "min_severity": "", "open_case": False},
        "steps": {
            "ask": {"type": "question", "title": "Does the branch know this payment?", "text": "Call the branch about {user}.",
                    "answers": {"Yes": "note", "No": "lock"}},
            "lock": {"type": "action", "title": "Lock the account", "action": "lock_user", "target": "{user}",
                     "adapter": "simulation", "next": "note", "on_failure": "note"},
            "note": {"type": "note", "title": "Write it down", "text": "The branch was asked about {user}."}}}})  # fmt: skip
    if book.get("id"):
        ask(
            "POST",
            f"/playbooks/{book['id']}/publish",
            analyst,
            {"version": book["version"]},
            expect=403,
        )
        ask("POST", f"/playbooks/{book['id']}/publish", admin, {"version": book["version"]})
        run = ask("POST", f"/playbooks/{book['id']}/start", analyst, {"values": {"user": "sohel"}})
        time.sleep(1)
        ask("GET", f"/playbooks/runs/{run['id']}", analyst)

    print("\n7. Rights for an hour, and a review of all accounts")
    wanted = ask("POST", "/access/elevations", analyst, {"permissions": ["detections:write"], "reason": "Tune the payment rules tonight",
                                                         "ticket": "CHG-7", "minutes": 60})  # fmt: skip
    if wanted.get("id"):
        ask("POST", f"/access/elevations/{wanted['id']}/decision", admin, {"approve": True})
    ask("POST", "/access/reviews", admin, {"title": "First quarter", "days": 14})

    print("\n8. What an auditor reads: controls with what is missing")
    ask("POST", "/controls/templates/SOC%202", admin)
    state = ask(
        "GET",
        f"/assurance?start={NOW - timedelta(days=30):%Y-%m-%dT%H:%M:%SZ}&end={NOW:%Y-%m-%dT%H:%M:%SZ}&framework=SOC%202",
        admin,
    )
    print(f"       -> {state['counts']}")
    check(
        "nothing counts as tested without a test", state["counts"]["tested"] == 0, state["counts"]
    )
    print(f"\n{client.failures} failed" if client.failures else "\nAll steps worked.")
    return min(client.failures, 1)


if __name__ == "__main__":
    sys.exit(main())
