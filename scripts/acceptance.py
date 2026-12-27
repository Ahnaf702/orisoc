"""Follows synthetic attack logs through a running installation: syslog, search, alert, case.

    echo PASSWORD | python3 scripts/acceptance.py --url https://127.0.0.1 --email admin@soc.lan
    echo PASSWORD | python3 scripts/acceptance.py --url https://127.0.0.1 --email ... --recheck

It needs an administrator, no demo accounts, and only the standard library. The logs are written
here, and use an address that is reserved for documentation. The case and the alert are closed at
the end, and stay as a record. --recheck changes nothing: it looks for the events, the alert and
the case of the last run, for example after a restart, an upgrade or a restore.
"""

import argparse
import json
import secrets
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any

LINES = 12
TITLE = "Synthetic acceptance test"
failures = 0


def check(name: str, passed: Any, detail: Any = "") -> bool:
    global failures
    failures += not passed
    print(f"{'ok  ' if passed else 'FAIL'}  {name}{'' if passed else f': {str(detail)[:300]}'}")
    return bool(passed)


class Client:
    def __init__(self, url: str) -> None:
        self.base, self.token = url.rstrip("/") + "/api/v1", ""
        self.tls = ssl.create_default_context()
        if urllib.parse.urlsplit(url).hostname in ("127.0.0.1", "localhost"):
            # The certificate is for the public name, and the connection stays on this server.
            self.tls.check_hostname, self.tls.verify_mode = False, ssl.CERT_NONE

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        request = urllib.request.Request(self.base + path, method=method)  # noqa: S310
        if body is not None:
            request.data = json.dumps(body).encode()
            request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(request, timeout=60, context=self.tls) as reply:  # noqa: S310
                return reply.status, json.loads(reply.read() or b"null")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")

    def get(self, path: str) -> Any:
        status, reply = self.call("GET", path)
        return reply if status == 200 else {}

    def events(self, host: str, day: datetime) -> dict[str, Any]:
        span = {"start": (day - timedelta(hours=2)).isoformat(),
                "end": (day + timedelta(hours=2)).isoformat()}  # fmt: skip
        status, reply = self.call("POST", "/logs/search", {"range": span, "query": f"host:{host}"})
        return reply if status == 200 else {"total": 0, "rows": []}


def wait_for(read: Any, seconds: int) -> Any:
    deadline = time.time() + seconds
    while not (result := read()) and time.time() < deadline:
        time.sleep(3)
    return result


def run(client: Client, syslog: str, seconds: int) -> None:
    now = datetime.now(UTC)
    host = f"acceptance-{secrets.token_hex(3)}"
    attacker = f"198.51.100.{secrets.randbelow(250) + 2}"
    lines = [
        f"<38>1 {(now - timedelta(seconds=LINES - i)).isoformat()} {host} sshd 100 - - "
        f"Failed password for root from {attacker} port {40000 + i} ssh2"
        for i in range(LINES)
    ]
    server, port = syslog.rsplit(":", 1)
    with socket.create_connection((server, int(port)), timeout=10) as tcp:
        tcp.sendall("".join(f"{line}\n" for line in lines).encode())
    print(f"      sent {LINES} synthetic lines to {syslog}, as {host}, from {attacker}")

    page = wait_for(
        lambda: (p := client.events(host, now))["total"] == LINES and p, seconds
    ) or client.events(host, now)
    if not check(f"all {LINES} events can be searched", page["total"] == LINES, page["total"]):
        return
    row = page["rows"][0]
    fields = {k: row.get(k) for k in ("action", "outcome", "user", "src_ip")}
    expected = {
        "action": "logon",
        "outcome": "failure",
        "user": "root",
        "src_ip": attacker,
    }
    check("they are understood as failed logons", fields == expected, fields)

    def find_alert() -> Any:
        found = client.get(f"/alerts?search={attacker}").get("alerts", [])
        return next((a for a in found if a["rule_name"] == "Brute force from one address"), None)

    alert = wait_for(find_alert, seconds)
    if not check("a rule raises an alert", alert, f"none after {seconds} seconds"):
        return
    print(f"      {alert['title']}, severity {alert['severity']}, risk {alert['risk_score']}")

    marker = {
        "host": host,
        "address": attacker,
        "at": now.isoformat(),
        "alert": alert["id"],
    }
    status, case = client.call("POST", "/cases", {
        "title": f"{TITLE} {host}", "description": json.dumps(marker), "alert_ids": [alert["id"]],
    })  # fmt: skip
    if not check("a case is opened from the alert", status == 201, case):
        return
    linked = client.get(f"/cases/by-alert/{alert['id']}")
    check("the alert is linked to the case", case["id"] in json.dumps(linked), linked)
    status, evidence = client.call("POST", f"/cases/{case['id']}/evidence", {
        "kind": "event", "event_id": row["event_id"], "timestamp": row["timestamp"],
    })  # fmt: skip
    check(
        "an event is kept as evidence",
        status == 201 and evidence.get("sha256"),
        evidence,
    )
    print(f"      case #{case['number']}: {case['title']}")

    status, reply = client.call("PATCH", f"/cases/{case['id']}", {
        "status": "closed", "resolution": "benign", "closing_note": "Synthetic data of a test.",
    })  # fmt: skip
    check("the case is closed", status == 200, reply)
    status, reply = client.call("PATCH", f"/alerts/{alert['id']}", {
        "status": "false_positive", "note": "Synthetic data of a test."})  # fmt: skip
    check("the alert is closed", status == 200, reply)


def recheck(client: Client) -> None:
    status, reply = client.call("GET", "/cases?" + urllib.parse.urlencode({"search": TITLE}))
    cases = reply.get("cases", []) if status == 200 else []
    cases = [c for c in cases if c["title"].startswith(TITLE)]
    if not check("the case of the last run is there", cases, reply):
        return
    case = client.get(f"/cases/{max(cases, key=lambda c: c['number'])['id']}")
    marker = json.loads(case.get("description") or case["case"]["description"])
    print(f"      {TITLE} {marker['host']}, from {marker['at']}")
    page = client.events(marker["host"], datetime.fromisoformat(marker["at"]))
    check(f"its {LINES} events are there", page["total"] == LINES, page["total"])
    alert = client.get(f"/alerts/{marker['alert']}")
    check("its alert is there", marker["address"] in json.dumps(alert), alert)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--url", default="https://127.0.0.1")
    parser.add_argument("--syslog", default="127.0.0.1:514")
    parser.add_argument("--email", required=True)
    parser.add_argument("--seconds", type=int, default=240, help="how long to wait for each step")
    parser.add_argument("--recheck", action="store_true")
    args = parser.parse_args()
    client = Client(args.url)
    password = sys.stdin.readline().rstrip("\n")
    status, reply = client.call("POST", "/auth/token", {"email": args.email, "password": password})
    if check("the administrator can sign in", status == 200, reply):
        client.token = reply["access_token"]
        if args.recheck:
            recheck(client)
        else:
            run(client, args.syslog, args.seconds)
    print("All steps passed." if not failures else f"{failures} steps failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
