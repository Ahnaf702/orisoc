"""Obligations, controls, audits and reports of a bank that does not exist, through the API.

Usage: python3 scripts/governance_example.py [http://127.0.0.1:8080]      needs the demo users

Run it on a demo only, after scripts/demo_incident.py and scripts/bank_example.py. Every person,
decision and number is invented. The obligations are examples of how a bank could decide: your
legal and compliance people decide for you. Nothing is sent to an authority or to anybody else.
"""

import json
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from client import PASSWORD, call, finish, sign_in, wait_for

NOW = datetime.now(UTC)
LABEL = "Synthetic example data"
CHOSEN = [
    ("bangladesh-banking", "bb-ict-4", "We are a bank in Bangladesh (example).", []),
    ("bangladesh-banking", "bb-csf-1", "We are a bank in Bangladesh (example).", []),
    (
        "cards-and-swift",
        "pci-dss-401",
        "We issue cards (example).",
        ["Core banking (example)"],
    ),
    (
        "security-operations",
        "cis-controls",
        "Our own policy names these controls (example).",
        [],
    ),
]


def ask(method: str, path: str, token: str, body: Any = None) -> Any:
    status, reply = call(method, f"/api/v1{path}", body, token)
    print(f"{'ok  ' if 200 <= status < 300 else '    '} {status} {method} {path}")
    if status >= 400:
        print(f"         {json.dumps(reply)[:220]}")
    return reply


def person(admin: str, name: str, title: str, role: str) -> str:
    """An account of the example. The password is the public one of the demo."""
    ask("POST", "/users", admin, {
        "email": f"{name}@example.com", "display_name": title, "role": role, "password": PASSWORD})  # fmt: skip
    return sign_in(name)


def obligations(admin: str, second: str) -> None:
    print("\n1. Obligations: one person proposes, another one approves")
    ask("PUT", "/compliance/profile", admin, {
        "legal_entity": "Example Bank PLC (invented)", "jurisdictions": ["BD"], "licenses": ["scheduled bank"],
        "products": ["cards", "internet banking"], "payment_channels": ["RTGS", "SWIFT"], "is_critical": True})  # fmt: skip
    known = {c["instrument"]["id"]: c for c in ask("GET", "/compliance/instruments", admin)}
    for pack, name, why, sources in CHOSEN:
        # A clause whose text nobody could check needs a note of the person who read it.
        read = {
            c["id"]: {"why": "Example: a person read the text of this clause."}
            for c in known[name]["instrument"]["clauses"]
            if c.get("unconfirmed")
        }
        made = ask("POST", "/compliance/obligations", admin, {
            "pack": pack, "instrument": name, "applies": True, "why": why, "owner": "compliance@example.com",
            "next_review": f"{NOW.year + 1}-12-31", "sources": sources, "clauses": read})  # fmt: skip
        if "id" in made:
            ask(
                "POST",
                f"/compliance/obligations/{made['id']}/decision",
                second,
                {"approve": True, "version": made["version"]},
            )
    ask("PUT", "/compliance/measuring", admin, {"on": True})


def controls(admin: str, second: str) -> None:
    print("\n2. Controls: measured, entered by hand, and an exception")
    for name in (
        "LOG-01",
        "LOG-05",
        "LOG-08",
        "IAM-01",
        "DET-01",
        "INC-01",
        "INC-04",
        "PAY-01",
    ):
        ask("POST", f"/compliance/controls/{name}/measure", admin)
    made = ask("POST", "/compliance/controls/RES-01/results", admin, {
        "state": "passed", "summary": "Example: a backup was restored on another server.", "population": 1, "passed": 1,
        "start": (NOW - timedelta(days=12)).isoformat(), "end": (NOW - timedelta(days=11)).isoformat(),
        "evidence": [{"kind": "document", "reference": "RESTORE-EXAMPLE-1"}]})  # fmt: skip
    if "id" in made:
        ask("POST", f"/compliance/results/{made['id']}/review", second)
    asked = ask("POST", "/compliance/controls/LOG-05/exceptions", admin, {
        "reason": "Example: the new disks come in March.", "risk": "Older events cannot be found.",
        "compensating": "The archive keeps a copy.", "until": (NOW + timedelta(days=60)).isoformat()})  # fmt: skip
    if "id" in asked:
        ask(
            "POST",
            f"/compliance/exceptions/{asked['id']}/decision",
            second,
            {"approve": True},
        )
    ask("POST", "/findings", admin, {
        "title": "Two administrators share one account", "severity": "high", "expected": "Each person has an account.",
        "actual": "The account ops-root was used from two desks at the same time.", "owner": "admin@example.com",
        "cause": "The old switch knows one account only."})  # fmt: skip


def duties(admin: str, second: str) -> None:
    print("\n3. A case that an authority may have to hear of. OriSOC sends nothing")
    case = ask("POST", "/cases", admin, {
        "title": "Payment T-0099 entered and approved by one person", "severity": "critical"})  # fmt: skip
    for duty in ask("POST", f"/cases/{case['id']}/duties", admin):
        path = f"/duties/{duty['id']}"
        ask(
            "POST",
            f"{path}/assessment",
            admin,
            {"is_needed": True, "why": "Example: a payment was changed."},
        )
        ask(
            "PUT",
            f"{path}/draft",
            admin,
            {"text": "Example of a first message. It was not sent to anybody."},
        )
        ask("POST", f"{path}/approval", second)


def audit(admin: str, second: str, auditor: str) -> None:
    print("\n4. An internal audit with a sample that can be drawn again")
    ask("PUT", "/audits/plan", auditor, {"year": NOW.year, "items": [
        {"title": "Accounts and rights", "programs": ["identity"], "month": 2, "likelihood": 3, "impact": 5},
        {"title": "Payments", "programs": ["banking"], "month": 6, "likelihood": 4, "impact": 5},
        {"title": "Recovery", "programs": ["storage"], "month": 10, "likelihood": 2, "impact": 5}]})  # fmt: skip
    ask("POST", f"/audits/plan/{NOW.year}/approval", second)
    made = ask("POST", "/audits", auditor, {
        "name": f"Accounts and rights {NOW.year} (example)", "kind": "internal", "mandate": "Example: decision of the audit committee.",
        "scope": "Accounts and rights in OriSOC.", "programs": ["identity"], "start": (NOW - timedelta(days=30)).isoformat(),
        "end": datetime.now(UTC).isoformat(), "lead": "auditor.lead@example.com", "reviewer": "second@example.com"})  # fmt: skip
    if "id" not in made:
        return
    path = f"/audits/{made['id']}"
    for who, name in ((auditor, "auditor.lead"), (second, "second")):
        ask(
            "POST",
            f"{path}/declaration",
            who,
            {"person": f"{name}@example.com", "is_independent": True},
        )
    ask("POST", f"{path}/begin", auditor)
    sample = ask("POST", f"{path}/samples", auditor, {
        "title": "New accounts", "population": "accounts_created", "method": "random", "size": 3,
        "rationale": "New accounts are the largest risk."})  # fmt: skip
    if sample.get("items"):
        items = [{"id": i["id"], "result": "ok"} for i in sample["items"]]
        items[0] |= {"result": "exception", "note": "There is no ticket for it."}
        ask("POST", f"/audits/samples/{sample['id']}/results", auditor, {
            "items": items, "conclusion": "One of the accounts has no ticket."})  # fmt: skip
    ask("POST", f"{path}/findings", auditor, {
        "title": "An account without a ticket", "severity": "medium", "expected": "Each account has a ticket.",
        "actual": "One of three has none."})  # fmt: skip
    ask("POST", f"{path}/requests", auditor, {"title": "List of leavers", "asked_of": "analyst@example.com"})  # fmt: skip


def reports(maker: str, approver: str) -> None:
    print("\n5. Reports from one snapshot, reviewed and approved by somebody else")
    now = datetime.now(UTC)
    for template, days, language in (("soc-daily", 1, "en"), ("board", 30, "en"), ("compliance", 30, "en"), ("soc-weekly", 7, "bn")):  # fmt: skip
        run = ask("POST", "/reporting/runs", maker, {
            "template": template, "start": (now - timedelta(days=days)).isoformat(), "end": now.isoformat(),
            "language": language, "label": LABEL})  # fmt: skip
        if "id" not in run:
            continue
        path = f"/reporting/runs/{run['id']}"
        wait_for(
            f"{template} is ready",
            lambda path=path: (
                call("GET", f"/api/v1{path}", None, maker)[1]["status"] not in ("queued", "running")
            ),
        )
        if template in ("board", "soc-daily"):
            ask("POST", f"{path}/review", approver)
            ask("POST", f"{path}/approve", approver)
    ask("POST", "/reporting/schedules", maker, {
        "name": "Daily report of the SOC", "template": "soc-daily", "cadence": "daily", "hour": 6,
        "recipients": ["admin@example.com"]})  # fmt: skip


def boards(admin: str, second: str) -> None:
    print("\n6. Boards from a template, and one for everybody that a second person approves")
    found = ask("GET", "/console-boards", admin)
    for template in found["templates"]:
        content = {k: template[k] for k in ("title", "about", "hours", "query", "widgets")}
        made = ask("POST", "/console-boards", admin, content)
        if template["id"] == "analyst" and "id" in made:
            ask("PUT", f"/console-boards/{made['id']}/sharing", admin, {
                "shares": [{"who": "everyone", "rights": ["view"]}], "landing_for": ["analyst"]})  # fmt: skip
            ask("POST", f"/console-boards/{made['id']}/approve", second)


def playbooks_and_sources(admin: str) -> None:
    print("\n7. A playbook of the library and a source that is checked before it is used")
    library = ask("GET", "/playbooks/library", admin)
    for item in library[:3]:
        ask("POST", f"/playbooks/library/{item['id']}", admin)
    made = ask(
        "POST",
        "/onboarding",
        admin,
        {
            "settings": {
                "name": "Branch firewall (example)",
                "parser": "json",
                "transport": "http",
            }
        },
    )
    if "id" in made:
        line = json.dumps(
            {
                "timestamp": NOW.isoformat(),
                "host": "fw-1",
                "user": "-",
                "src_ip": "192.0.2.9",
                "message": "allow",
            }
        )
        ask(
            "POST",
            f"/onboarding/{made['id']}/check",
            admin,
            {
                "text": line,
                "parser": "json",
                "expected": ["timestamp", "src_ip", "user"],
            },
        )


def main() -> int:
    admin = sign_in("admin")
    if not admin:
        return 1
    second = person(admin, "second", "Second person (example)", "admin")
    auditor = person(admin, "auditor.lead", "Lead auditor (example)", "admin")
    obligations(admin, second)
    controls(admin, second)
    duties(admin, second)
    audit(admin, second, auditor)
    boards(admin, second)
    playbooks_and_sources(admin)
    time.sleep(1)
    # The first administrator may see cases of closed groups, so that one reviews.
    reports(second, admin)
    print("\nOpen Compliance, Audits, Reporting and Boards in the web app to see the result.")
    return finish()


if __name__ == "__main__":
    sys.exit(main())
