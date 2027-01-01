"""The whole way of an analyst through a running OriSOC: from a source that nobody knew to a checked report.

Usage: python3 scripts/release_gate.py [http://127.0.0.1:8080] [--syslog 127.0.0.1:5514]      needs the demo users

Two systems send by two ways: a VPN by HTTPS, and a Linux server by syslog. The same address guesses a
password at the one and gets in at the other. The script follows that to a case, a simulated answer
and a signed report, and checks on its way that people without the right see nothing, that nobody
approves the own work, and that a changed file is found.

Everything is invented. Run it on a demo only. Nothing leaves OriSOC, and no account or system is
touched: all actions are simulated. It can run again at any time, also after an upgrade or its way back.
"""

import io
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import client
from client import PASSWORD, call, check, finish, sign_in, wait_for

MARK = secrets.token_hex(3)
USER, HOST, VPN = f"gate.{MARK}", f"gate-{MARK}", f"Gate VPN {MARK}"
ADDRESS = f"198.51.100.{secrets.randbelow(200) + 20}"
SYSLOG = sys.argv[sys.argv.index("--syslog") + 1] if "--syslog" in sys.argv else "127.0.0.1:5514"
NOW = datetime.now(UTC)
HERE = Path(__file__).parent


def api(
    method: str,
    path: str,
    token: str,
    body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    return call(method, f"/api/v1{path}", body, token, headers)


def span(hours: float = 3) -> dict[str, str]:
    end = datetime.now(UTC)
    return {
        "start": (end - timedelta(hours=hours)).isoformat(),
        "end": (end + timedelta(minutes=1)).isoformat(),
    }


def found(token: str, query: str) -> dict[str, Any]:
    status, reply = api("POST", "/logs/search", token, {"range": span(), "query": query})
    return reply if status == 200 else {"total": 0, "rows": [], "refused": status}


def vpn(count: int, seconds_ago: int, **more: Any) -> str:
    """Records in a form that OriSOC was never told about."""
    return "\n".join(json.dumps({
        "timestamp": (datetime.now(UTC) - timedelta(seconds=seconds_ago + count - n)).isoformat(), "host": "vpn-gate", "category": "authentication",
        "action": "logon", "outcome": "failure", "user": USER, "src_ip": ADDRESS, "message": f"VPN sign-in {n} refused", **more}) for n in range(count))  # fmt: skip


def person(admin: str, name: str, role: str) -> str:
    api("POST", "/users", admin, {
        "email": f"{name}@example.com", "display_name": f"{name} (release gate)", "role": role, "password": PASSWORD})  # fmt: skip
    return sign_in(name)


def onboard(admin: str) -> str:
    print("\n1. A source that nobody knew, checked before it is used")
    status, made = api("POST", "/onboarding", admin, {"settings": {"name": VPN, "parser": "json", "transport": "http"}})  # fmt: skip
    check("the source is a draft", status == 201, made)
    path = f"/onboarding/{made['id']}"
    status, bad = api("POST", f"{path}/check", admin, {"text": vpn(3, 5, user="-"), "parser": "json", "expected": ["user"]})  # fmt: skip
    problems = " ".join(bad["data"]["result"]["problems"])
    check("a sample without the user is not ready", not bad["data"]["result"]["is_ready"] and "user" in problems, problems)  # fmt: skip
    check("and is not put into use", api("POST", f"{path}/promote", admin, {})[0] == 409)
    status, good = api("POST", f"{path}/check", admin, {"text": vpn(3, 5), "parser": "json", "expected": ["timestamp", "user", "src_ip"]})  # fmt: skip
    check("its fields are understood", good["data"]["result"]["is_ready"], good["data"]["result"]["problems"])  # fmt: skip
    check("nothing of the sample is kept", ADDRESS not in json.dumps(good))
    status, used = api("POST", f"{path}/promote", admin, {})
    check("it is in use", status == 200 and used["key"], used)
    return str(used["key"])


def attack(key: str, analyst: str) -> dict[str, Any]:
    print("\n2. Two systems and two ways: HTTPS and syslog")
    lines = vpn(8, 30)
    status, reply = call("POST", "/api/v1/logs", lines, headers={"X-OriSOC-Key": key})
    check("the VPN sent by HTTPS", status in (200, 202), reply)
    at = datetime.now(UTC)
    server, port = SYSLOG.rsplit(":", 1)
    with socket.create_connection((server, int(port)), timeout=10) as tcp:
        tcp.sendall((
            f"<38>1 {(at - timedelta(seconds=10)).isoformat()} {HOST} sshd 100 - - Accepted password for {USER} from {ADDRESS} port 40100 ssh2\n"
            f"<86>1 {(at - timedelta(seconds=5)).isoformat()} {HOST} sudo 101 - - {USER} : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/sbin/useradd support\n").encode())  # fmt: skip
    # The same records again, as after a broken connection, and one that is two hours late.
    call("POST", "/api/v1/logs", lines, headers={"X-OriSOC-Key": key})
    call(
        "POST",
        "/api/v1/logs",
        vpn(1, 7200, message="late"),
        headers={"X-OriSOC-Key": key},
    )
    events = wait_for("the events of both can be searched", lambda: (p := found(analyst, f"user:{USER} host:{HOST}"))["total"] >= 2 and p)  # fmt: skip
    events = found(analyst, f"user:{USER}")
    hosts = {r["host"] for r in events["rows"]}
    check("one search shows both systems", {HOST, "vpn-gate"} <= hosts, hosts)
    late = found(analyst, f"user:{USER} message:late")["rows"]
    two_hours = (datetime.now(UTC) - timedelta(minutes=90)).isoformat()
    check("a late record keeps its own time", late and late[0]["timestamp"] < two_hours, late[:1])

    def alerts() -> list[dict[str, Any]]:
        listed = api("GET", f"/alerts?search={ADDRESS}", analyst)[1].get("alerts", [])
        return [a for a in listed if a["rule_name"] == "Successful logon after brute force" and a["created_at"] >= NOW.isoformat()[:19]]  # fmt: skip

    alert = wait_for("one rule joins both systems to one alert", alerts, 240)
    time.sleep(20)
    check(
        "records that came twice raise no second alert",
        len(alerts()) == 1,
        len(alerts()),
    )
    return dict(alert[0]) if alert else {}


def investigate(analyst: str, alert: dict[str, Any]) -> dict[str, Any]:
    print("\n3. A case with its evidence, and a summary that names its sources")
    status, case = api("POST", "/cases", analyst, {"title": f"Guessed password of {USER} (release gate)", "severity": "critical", "alert_ids": [alert["id"]]})  # fmt: skip
    check("the case is open", status == 201, case)
    row = found(analyst, f"user:{USER} outcome:success")["rows"][0]
    status, kept = api("POST", f"/cases/{case['id']}/evidence", analyst, {"kind": "event", "event_id": row["event_id"], "timestamp": row["timestamp"]})  # fmt: skip
    check("an event is kept with its sum", status == 201 and kept.get("sha256"), kept)
    status, draft = api("POST", "/assistant/workflows/triage", analyst, {"alert": alert["id"]})
    facts = draft["content"]["facts"] if status == 201 else []
    check("the summary has facts, and each names its evidence", facts and all(f["refs"] for f in facts), draft)  # fmt: skip
    check(
        "it is a draft until somebody decides",
        status == 201 and draft["status"] == "open",
    )
    return dict(case)


def intelligence(admin: str, analyst: str) -> None:
    print("\n4. A question through MCP, by a program that may only read")
    name = f"gate-{MARK}"
    status, token = api("POST", "/api-tokens", admin, {
        "name": name, "permissions": ["mcp:use", "intel:read", "logs:read"], "days": 1, "owner": "admin@example.com", "purpose": "Release gate"})  # fmt: skip
    value = token.get("value", "") if status in (200, 201) else ""
    check("a token for one day", value, token)
    refused = api("POST", "/api-tokens", admin, {"name": f"{name}-x", "permissions": ["response:approve"]})[0]  # fmt: skip
    check("no token can approve something", refused == 400, refused)
    before = api("GET", "/mcp/status", admin)[1]["settings"]
    ask = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sighting_history", "arguments": {"value": ADDRESS}}}  # fmt: skip
    api("PUT", "/mcp/settings", admin, before | {"clients": [c for c in before["clients"] if c != f"token:{name}"]})  # fmt: skip
    check(
        "a program that nobody named is refused",
        api("POST", "/mcp", value, ask)[0] == 403,
    )
    api("PUT", "/mcp/settings", admin, before | {"is_enabled": True, "clients": [*before["clients"], f"token:{name}"]})  # fmt: skip
    status, reply = api("POST", "/mcp", value, ask)
    check("it learns how often the address was seen", status == 200 and '"found"' in json.dumps(reply).replace("\\", ""), reply)  # fmt: skip
    status, tools = api("POST", "/mcp", value, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [t["name"] for t in tools.get("result", {}).get("tools", [])]
    check("no tool changes anything", names and not [n for n in names if any(w in n for w in ("create", "update", "delete", "block", "approve"))], names)  # fmt: skip
    api("PUT", "/mcp/settings", admin, before)
    status, known = api("POST", "/intel/describe", analyst, {"value": "10.0.0.7", "ask": True})
    check("an address of our own is not sent out", status == 200 and known["is_internal"] and not [s for s in known["sources"] if s["source"] != "Indicators in OriSOC" and s["state"] != "not_sent"], known)  # fmt: skip


def boards(analyst: str, viewer: str) -> None:
    print("\n5. A board of one's own, shared and taken back")
    widgets = [
        {"id": "logs", "type": "kpi", "title": "Events of the account", "query": f"user:{USER}", "x": 0, "y": 0, "w": 4, "h": 2},
        {"id": "cases", "type": "kpi", "title": "Open cases", "metric": "cases_open", "x": 4, "y": 0, "w": 4, "h": 2}]  # fmt: skip
    status, board = api("POST", "/console-boards", analyst, {"title": f"Gate {MARK}", "widgets": widgets})  # fmt: skip
    check("the board is made", status == 201, board)
    path = f"/console-boards/{board['id']}"
    moved = [widgets[1] | {"x": 0}, widgets[0] | {"x": 4}, widgets[0] | {"id": "copy", "x": 8, "title": "A copy"}]  # fmt: skip
    status, saved = api("PUT", path, analyst, {"title": f"Gate {MARK}", "widgets": moved, "version": board["version"]})  # fmt: skip
    check("its widgets are moved and copied", status == 200 and [w["x"] for w in saved["data"]["widgets"]] == [0, 4, 8], saved)  # fmt: skip
    check("an old version overwrites nothing", api("PUT", path, analyst, {"title": "x y", "widgets": [], "version": board["version"]})[0] == 409)  # fmt: skip
    data = api("POST", "/console-boards/data", analyst, {"widget": widgets[0]})[1]
    check("the analyst sees the figure", data.get("total", 0) >= 11, data)
    check("nobody else knows the board", api("GET", path, viewer)[0] == 404)
    api("PUT", f"{path}/sharing", analyst, {"shares": [{"who": "viewer@example.com", "rights": ["view"]}]})  # fmt: skip
    check("a viewer opens it", api("GET", path, viewer)[0] == 200)
    data = api("POST", "/console-boards/data", viewer, {"widget": widgets[0]})[1]
    check("and sees no figure of the logs", data["status"] == "denied" and "total" not in data, data)  # fmt: skip
    check("and cannot take it out", api("GET", f"{path}/export", viewer)[0] in (403, 404))
    api("PUT", f"{path}/sharing", analyst, {"shares": []})
    check("after that it is gone for the viewer", api("GET", path, viewer)[0] == 404)
    api("DELETE", path, analyst)


def respond(admin: str, second: str, analyst: str, case: dict[str, Any]) -> None:
    print("\n6. A simulated answer, and nobody approves the own work")
    listed = api("GET", "/playbooks", admin)[1]["playbooks"]
    playbook = next(
        (p for p in listed if p["name"].startswith("Release gate") and p["status"] == "active"),
        None,
    )
    if playbook is None:
        steps = {
            "ask": {"type": "question", "title": "Did the person do this?", "text": "Call {user}.", "answers": {"Yes": "note", "No": "lock"}},
            "lock": {"type": "action", "title": "Lock the account", "action": "lock_user", "target": "{user}", "next": "look"},
            "look": {"type": "check", "title": "Is it quiet now", "query": "user:{user} outcome:success", "minutes": 5, "found": "note", "next": "note"},
            "note": {"type": "note", "title": "Write it down", "text": "The answer for {user} is over."}}  # fmt: skip
        status, playbook = api("POST", "/playbooks", admin, {"name": f"Release gate {MARK}", "playbook": {"description": "Made by scripts/release_gate.py", "start": "ask", "steps": steps}})  # fmt: skip
        path = f"/playbooks/{playbook['id']}/publish"
        refused = api("POST", path, admin, {"version": playbook["version"]})[0]
        check("its author cannot put it into use", refused in (403, 409), refused)
        status, playbook = api("POST", path, second, {"version": playbook["version"]})
        check("somebody else does", status == 200, playbook)
    status, run = api("POST", f"/playbooks/{playbook['id']}/start", analyst, {"case_id": case["id"], "values": {"user": USER}})  # fmt: skip
    check("it starts for the case", status == 201, run)
    path = f"/playbooks/runs/{run['id']}"

    def waits() -> bool:
        return bool(api("GET", path, analyst)[1]["run"]["step"] == "ask")

    wait_for("it asks a person", waits, 60)
    status, reply = api("POST", f"{path}/answer", analyst, {"step": "ask", "answer": "No"})
    check("the answer counts", status == 200, reply)
    twice = api("POST", f"{path}/answer", analyst, {"step": "ask", "answer": "No"})[0]
    check("an answer counts once", twice == 409, twice)
    over = wait_for("the run comes to its end", lambda: (r := api("GET", path, analyst)[1])["run"]["status"] == "done" and r, 180)  # fmt: skip
    actions = api("GET", "/response/actions", analyst)[1]
    mine = [a for a in actions if a["case_id"] == case["id"]]
    check("one action, and only a simulated one", len(mine) == 1 and mine[0]["mode"] == "simulation" and mine[0]["status"] == "done", mine)  # fmt: skip
    check(
        "each step is written down",
        over and len(over["steps"]) >= 4,
        over and over["steps"],
    )


def report(
    admin: str,
    second: str,
    analyst: str,
    viewer: str,
    case: dict[str, Any],
    folder: Path,
) -> None:
    print("\n7. A report that somebody else approves and that anybody can check")
    body = {"template": "incident", "case_id": case["id"], "label": "Synthetic example data", **span(6)}  # fmt: skip
    status, run = api("POST", "/reporting/runs", second, body)
    check("the report is made", status in (201, 202), run)
    path = f"/reporting/runs/{run['id']}"
    wait_for("it is ready", lambda: api("GET", path, second)[1]["status"] == "draft", 60)
    refused = api("POST", f"{path}/review", second)[0]
    check("its author cannot review it", refused == 403, refused)
    check("a colleague reviews it", api("POST", f"{path}/review", admin)[0] == 200)
    check("and approves it", api("POST", f"{path}/approve", admin)[0] == 200)
    check(
        "a viewer cannot open it",
        api("GET", f"{path}/content", viewer)[0] in (403, 404),
    )
    key = api("GET", "/evidence/keys", admin)[1][0]["public_key"]
    status, package = _bytes(f"{path}/file.zip", second)
    good, bad = folder / "report.zip", folder / "changed.zip"
    good.write_bytes(package)
    changed = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(package)) as old,
        zipfile.ZipFile(changed, "w") as new,
    ):
        for name in old.namelist():
            content = old.read(name)
            new.writestr(name, content.replace(b"critical", b"harmless") if name.endswith((".csv", ".json")) and "manifest" not in name else content)  # fmt: skip
    bad.write_bytes(changed.getvalue())
    for file, expected in ((good, 0), (bad, 1)):
        done = subprocess.run([sys.executable, HERE / "verify_evidence.py", file, "--key", key], capture_output=True, text=True, check=False)  # fmt: skip
        check("the signed package is right" if expected == 0 else "a changed package is found", done.returncode == expected, done.stdout[-300:] + done.stderr[-300:])  # fmt: skip
    for form in ("pdf", "docx", "xlsx", "csv", "html", "json"):
        status, content = _bytes(f"{path}/file.{form}", second)
        check(f"the same report as {form}", status == 200 and len(content) > 500, status)
    verdict = api("POST", "/audit-log/verify", admin)[1]
    check(
        "the audit log is whole",
        verdict["problems"] == [] and verdict["missing"] == 0,
        verdict,
    )


def _bytes(path: str, token: str) -> tuple[int, bytes]:
    import urllib.request

    request = urllib.request.Request(f"{client.BASE}/api/v1{path}", headers={"Authorization": f"Bearer {token}"})  # noqa: S310  # fmt: skip
    with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310
        return reply.status, reply.read()


def tenants(admin: str) -> None:
    print("\n8. The same account in another tenant")
    found_ = [t for t in api("GET", "/tenants", admin)[1] if t["slug"] != "default" and t["status"] == "active"]  # fmt: skip
    if not found_:
        print("skip There is no second tenant. Make one: docs/ADMIN_GUIDE.md, Several customers")
        return
    other = {"X-OriSOC-Tenant": found_[0]["slug"]}
    status, made = api("POST", "/sources", admin, {"name": VPN, "parser": "json", "transport": "http"}, other)  # fmt: skip
    check("the other tenant has a source with the same name", status == 201, made)
    call("POST", "/api/v1/logs", vpn(2, 5, src_ip="203.0.113.200"), headers={"X-OriSOC-Key": made["key"]})  # fmt: skip

    def seen() -> Any:
        reply = api("POST", "/logs/search", admin, {"range": span(), "query": f"user:{USER}"}, other)[1]  # fmt: skip
        return reply.get("total") == 2 and reply

    reply = wait_for("it sees its own two events", seen, 60) or {"rows": []}
    check("and none of ours", ADDRESS not in json.dumps(reply["rows"]))
    check("we see none of its events", found(admin, "src_ip:203.0.113.200")["total"] == 0)


def main() -> int:
    admin, analyst, viewer = sign_in("admin"), sign_in("analyst"), sign_in("viewer")
    if not (admin and analyst and viewer):
        return 1
    second = person(admin, "second", "admin")
    key = onboard(admin)
    alert = attack(key, analyst)
    if alert:
        case = investigate(analyst, alert)
        intelligence(admin, analyst)
        boards(analyst, viewer)
        respond(admin, second, analyst, case)
        with tempfile.TemporaryDirectory() as folder:
            report(admin, second, analyst, viewer, case, Path(folder))
    tenants(admin)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
