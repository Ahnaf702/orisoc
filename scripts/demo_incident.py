"""One attack from the first log line to the audit record, against a running installation.

Usage: python3 scripts/demo_incident.py [base URL]

Every step uses the same interfaces as real devices and real analysts, and prints what came
back. It needs the demo users (SEED_DEMO_USERS=true) and only the standard library. The logs
are synthetic: they are written here, and use addresses that are reserved for documentation.
docs/DEMO.md shows each step with curl and in the web app.
"""

import json
import os
import secrets
import socket
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from client import BASE, call, check, finish, sign_in, wait_for

API = "/api/v1"


def step(number: int, text: str) -> None:
    print(f"\n{number:2}. {text}")


def show(name: str, value: Any) -> None:
    print(f"      {name}: {value}")


def send_syslog(lines: list[str]) -> str:
    server, port = os.environ.get("SYSLOG_ADDRESS", "127.0.0.1:5514").rsplit(":", 1)
    with socket.create_connection((server, int(port)), timeout=10) as tcp:
        for line in lines:
            tcp.sendall(line.encode() + b"\n")
    return f"{server}:{port}"


def main() -> int:
    admin, analyst = sign_in("admin"), sign_in("analyst")
    if not admin or not analyst:
        return finish()

    def get(path: str, token: str = analyst) -> Any:
        return call("GET", API + path, token=token)[1]

    def post(path: str, body: Any, token: str = analyst) -> Any:
        return call("POST", API + path, body, token)[1]

    now = datetime.now(UTC)
    attacker, host = f"203.0.113.{secrets.randbelow(200) + 50}", f"demo-{secrets.token_hex(3)}"
    span = {"start": (now - timedelta(hours=1)).isoformat(),
            "end": (now + timedelta(minutes=10)).isoformat()}  # fmt: skip

    step(1, "Write synthetic logs: ten wrong SSH passwords, a correct one, and a new account")
    events = [
        (f"Failed password for deploy from {attacker} port {40000 + i} ssh2", "sshd")
        for i in range(10)
    ]
    events += [(f"Accepted password for deploy from {attacker} port 40010 ssh2", "sshd"),
               ("new user: name=support7, UID=1009, GID=1009, home=/home/support7, shell=/bin/bash",
                "useradd")]  # fmt: skip
    lines = [
        f"<38>1 {(now - timedelta(seconds=60 - i * 4)).isoformat()} {host} {program} 100 - - {text}"
        for i, (text, program) in enumerate(events)
    ]
    show("first line", lines[0])

    step(2, "Send them to the syslog collector")
    show("sent", f"{len(lines)} lines to {send_syslog(lines)} over TCP")

    step(3, "They are parsed and normalized")
    query = {"range": span, "query": f"host:{host}", "descending": False}
    page = wait_for("all lines can be searched",
                    lambda: (p := post("/logs/search", query)).get("total") == len(lines) and p, 40)  # fmt: skip
    if not page:
        return finish()
    row = page["rows"][0]
    show(
        "first event",
        {k: row[k] for k in ("action", "outcome", "user", "src_ip", "host", "source_type")},
    )

    step(4, "ClickHouse holds the original line next to the normalized fields")
    stamp = urllib.parse.quote(row["timestamp"])
    event = get(f"/logs/{row['event_id']}?timestamp={stamp}")
    show("event id", event["event_id"])
    show("original", event["raw"])
    check("the original line is unchanged", event["raw"] == lines[0], event["raw"])

    step(5, "A detection rule connects the events")
    rule = next(r for r in get("/detections") if r["name"] == "Successful logon after brute force")
    show("rule", f"{rule['code']} {rule['name']}")
    show("logic", json.dumps(rule["logic"]))

    step(6, "The rule raises an alert (the detector runs every minute)")
    search = f"/alerts?search={attacker}"
    alert = wait_for("the alert exists", lambda: next(
        (a for a in get(search)["alerts"] if a["rule_name"] == rule["name"]), None), 180)  # fmt: skip
    if not alert:
        return finish()
    show("alert", alert["title"])

    step(7, "It has a severity and a risk score")
    show("severity", alert["severity"])
    show("risk", f"{alert['risk_score']} of 100: {'; '.join(alert['risk_reasons'])}")

    step(8, "It names MITRE ATT&CK techniques")
    for technique in alert["mitre"]:
        found = get(f"/hunts/techniques/{technique}")
        show(technique, f"{found['name']} ({', '.join(found['tactics'])})")

    step(9, "The dashboard shows it")
    overview = get(f"/soc/overview?{urllib.parse.urlencode(span)}")
    show("open alerts", overview["open_alerts"])
    show("attacking addresses", [a["name"] for a in overview["attackers"]][:5])
    show("in the browser", f"{BASE}/alerts/{alert['id']}")

    step(10, "An analyst opens a case")
    related = [a["id"] for a in get(f"/alerts?search={host}")["alerts"]]
    case = post("/cases", {"title": f"Break-in on {host}", "assignee": "analyst@example.com",
                           "alert_ids": list(dict.fromkeys([alert["id"], *related]))})  # fmt: skip
    check("the case is open", case.get("status") == "open", case)
    show(
        "case",
        f"#{case['number']} {case['title']}, {case['alert_count']} alerts, severity {case['severity']}",
    )
    kept = post(f"/cases/{case['id']}/evidence", {
        "kind": "event", "event_id": row["event_id"], "timestamp": row["timestamp"]})  # fmt: skip
    show("evidence", f"{kept['title']} (SHA-256 {kept['sha256'][:16]}...)")

    step(11, "The timeline shows what happened, in order")
    for entry in get(f"/cases/{case['id']}")["timeline"]:
        show(entry["at"], entry["title"])

    step(12, "The assistant analyzes the case")
    analysis = post(f"/cases/{case['id']}/analysis", {})
    for item in analysis["observations"][:4]:
        show("observed", f"{item['text']} [{', '.join(e[:8] for e in item['events'])}]")
    for text in analysis["hypotheses"]:
        show("may mean", text)
    for text in analysis["recommendations"][:3]:
        show("next step", text)
    show("written by", "fixed rules" if analysis["written_by"] == "local" else analysis["model"])
    check("every observation names events", all(o["events"] for o in analysis["observations"]))

    step(13, "A response action is simulated. Nothing is changed anywhere")
    action = post("/response/actions", {"kind": "block_ip", "target": attacker, "case_id": case["id"],
                                        "reason": "The address guessed a password"})  # fmt: skip
    show("action", action.get("result"))
    check("it was a simulation", action.get("mode") == "simulation", action)

    step(14, "Everything is in the audit records")
    entries = get("/audit?page_size=100", admin)["entries"]
    number = f"#{case['number']}"
    mine = [e for e in entries if e["resource"] in (number, case["id"], action["id"], attacker)]
    for entry in reversed(mine):
        show(entry["ts"], f"{entry['actor_email']} {entry['action']} {entry['outcome']}")
    chain = get("/response/audit", admin)
    show(
        "response record",
        f"{chain['entries']} entries, {'unchanged' if chain['is_intact'] else 'CHANGED'}",
    )
    check("the case and the action are in the audit log",
          {"case.create", "case.analyze"} <= {e["action"] for e in mine}
          and any(e["action"].startswith("response.") for e in entries), mine)  # fmt: skip
    print(f"\nOpen {BASE}/cases/{case['id']} to continue in the web app.")
    return finish()


if __name__ == "__main__":
    sys.exit(main())
