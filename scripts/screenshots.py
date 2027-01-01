"""Takes the pictures of the documents from a running OriSOC, and writes down where each one comes from.

Usage: python3 scripts/screenshots.py [http://127.0.0.1:8080] [--only NAME,NAME] [--axe axe.min.js]

Needs the demo users, Python with playwright and Pillow, and Chrome or Chromium. Run demo_incident.py,
bank_example.py, governance_example.py and release_gate.py first, so that there is something to see. Everything on the pictures is
invented. docs/images/manifest.json names for each picture its page, role, size, build and words for people who
cannot see it. A page that cannot be shown is written down with its reason, and no other picture takes its place.
With --axe each page is also checked for barriers (WCAG 2.2 A and AA).
"""

import io
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from client import BASE, PASSWORD, call, sign_in

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "docs/images"
ORIGIN = "scripts/demo_incident.py, scripts/bank_example.py, scripts/governance_example.py and scripts/release_gate.py"
WIDE, PHONE, WALL = (1360, 850), (390, 844), (1920, 1080)
# name, page and steps, size, role, words. A step is button=NAME, link=NAME, tab=NAME, css=SELECTOR, type=LABEL:TEXT, key=NAME, wait=MILLISECONDS or scroll=SELECTOR.
SHOTS: list[tuple[str, str, tuple[int, int], str, str]] = [
    ("sign-in", "/", WIDE, "", "The sign-in page on deep blue, with fields for email and password"),
    ("overview", "/security", (1360, 1250), "admin", "Security overview with the posture score, open alerts by severity, events over time and what waits"),
    ("overview-dark", "/security", (1360, 1250), "admin:dark", "The same overview in the dark theme, which stays selectable"),
    ("live", "/live", WIDE, "analyst", "Live events as they arrive, with severity, message and source"),
    ("alerts", "/alerts", WIDE, "analyst", "List of alerts with severity, risk, status and the person who works on each"),
    ("chain", "/chains|css=main a[href^='/chains/']", WIDE, "analyst", "An attack chain that joins several alerts across ATT&CK tactics"),
    ("case", "/cases|link=Break-in", (1360, 1100), "analyst", "A case with its analysis, timeline, evidence and tasks"),
    ("assistant", "/assistant|type=Question:What happened on dc01 in the last 24 hours?|key=Enter|wait=6000", (1360, 1000), "analyst", "The assistant answers a question and names the events behind each sentence"),
    ("draft", "/drafts|button=Alert triage", (1360, 1000), "analyst", "A triage draft with facts, possible explanations, missing data and evidence"),
    ("logs", "/logs", WIDE, "analyst", "Log search with a histogram and a table of events"),
    ("hunting", "/hunting", (1360, 1000), "analyst", "Hunting workspace with views, templates and searches over a long time"),
    ("clusters", "/hunting|tab=Similar events|wait=2500", WIDE, "analyst", "Groups of similar events, from rare to common"),
    ("behavior", "/behavior", WIDE, "analyst", "Accounts and computers with unusual behavior, with the reason for each score"),
    ("network", "/network", (1360, 1000), "analyst", "Connections between addresses inside and outside"),
    ("detections", "/detections", WIDE, "admin", "The library of 337 detection rules with their state"),
    ("coverage", "/detections|tab=Coverage|wait=1500", (1360, 1000), "admin", "ATT&CK coverage: which techniques have rules that work with the logs of now"),
    ("proposal", "/detections|tab=Proposals|button=Brute force from one address|wait=800", (1360, 1000), "admin", "A proposal that raises the limit of a rule, with the comparison on past events, waiting for a second person"),
    ("intelligence", "/intel|type=Address, domain, URL or sum of a file:203.0.113.45|button=Look|wait=2500", (1360, 900), "analyst", "What is known about an address, with the state of each source"),
    ("integrations", "/integrations", WIDE, "admin", "State of each connection with its last message"),
    ("sources", "/sources", WIDE, "admin", "Log sources with the time of their last event"),
    ("onboarding", "/onboarding|button=Gate VPN", (1360, 1000), "admin", "A new source: what came out of its sample, and the button that takes it back"),
    ("onboarding-sample", "/onboarding|button=Branch firewall", (1360, 1000), "admin", "The sample of a firewall: the user is unknown in each record, so the source is not ready"),
    ("mcp", "/connect", (1360, 1000), "admin", "OriSOC as an MCP server with five tools that only read, and the servers that it asks"),
    ("boards", "/boards", WIDE, "admin", "List of boards with their owner, who may see them and the favorites"),
    ("board-analyst", "/boards|link=Analyst", (1360, 1020), "admin", "Board of an analyst with urgent alerts, open cases, sources, the queue and events over time"),
    ("board-edit", "/boards|link=Analyst|button=Change", (1360, 1100), "admin", "The same board while it is changed: each widget has a handle, settings and a corner for its size"),
    ("board-settings", "/boards|link=Analyst|button=Change|button=Settings of Alert queue", (1360, 1000), "admin", "Settings of one widget"),
    ("board-manager", "/boards|link=SOC manager", (1360, 1020), "admin", "Board of the SOC manager with times, service levels and work per shift"),
    ("board-executive", "/boards|link=Executive", (1360, 1020), "admin", "Board for the management with incidents, risks and controls"),
    ("board-compliance", "/boards|link=Compliance", (1360, 1020), "admin", "Board for compliance with failed controls, duties and exceptions"),
    ("board-platform", "/boards|link=Platform health", (1360, 1020), "admin", "Board for the platform with sources, delay and storage"),
    ("board-banking", "/boards|link=Banking", (1360, 1020), "admin", "Board for a bank with payments and conflicts of roles"),
    ("board-customers", "/boards|link=Customers", WIDE, "admin", "Board of a provider with its customers"),
    ("board-wall", "/boards|link=Analyst|button=Wall view|wait=1500", WALL, "admin", "The board on a large screen, without the menu and with larger figures"),
    ("playbooks", "/playbooks", (1360, 1000), "admin", "Playbooks in use, the library and the last runs"),
    ("playbook", "/playbooks|button=False positive and closure", (1360, 950), "admin", "A ready playbook as a picture of its steps, beside the form for a dry run"),
    ("playbook-dry-run", "/playbooks|button=Stolen session|button=Try it|wait=1500", (1360, 1000), "admin", "A dry run of a ready playbook with invented answers"),
    ("response", "/response", WIDE, "admin", "Response actions with their approval, mode and result"),
    ("payments", "/payments", (1360, 800), "admin", "Payments of a day: a number is missing in the logs"),
    ("compliance", "/compliance|wait=800", (1360, 1000), "admin", "How far each approved obligation is met, and numbers that contradict each other"),
    ("obligations", "/compliance|tab=Obligations", (1360, 950), "admin", "Laws, guidelines and standards with the state of their text and the decision"),
    ("controls", "/compliance|tab=Controls", (1360, 1000), "admin", "Controls with their state, what was found and how long it counts"),
    ("findings", "/compliance|tab=Findings", (1360, 950), "admin", "Findings with severity, state, owner and date"),
    ("duties", "/compliance|tab=Duties to authorities|button=Case", (1360, 950), "admin", "A duty to tell an authority, with its time and history. Nothing is sent by OriSOC"),
    ("audits", "/audits|link=Accounts and rights", (1360, 1050), "auditor.lead", "An audit with its people, obligations, papers and samples"),
    ("audit-seal", "/audits|tab=Seal of the audit log|button=Check the last year|wait=1500", WIDE, "admin", "Checkpoints of the audit log, and the result of the check"),
    ("reporting", "/reporting", (1360, 950), "admin", "Catalog of reports with their Bengali names"),
    ("report", "/reporting|tab=Made reports|link=SOC manager, daily", (1360, 1100), "admin", "A report with its state, sum, sentences and figures"),
    ("report-bengali", "/reporting|tab=Made reports|link=SOC manager, weekly|select=Language of the file:bn|wait=1200", (1360, 1100), "admin", "A report whose title and headings are in Bengali"),
    ("report-designer", "/reporting|tab=Own designs|button=New design", (1360, 1000), "admin", "Designer for own reports with parts, lists and headings in two languages"),
    ("schedules", "/reporting|tab=Schedules", WIDE, "admin", "Schedules of reports with their recipients"),
    ("assurance", "/assurance|button=CC6.1", (1360, 800), "admin", "A control of the SOC 2 preparation, and what is missing for it"),
    ("holds", "/evidence", (1360, 800), "admin", "Holds that keep events although their days are over"),
    ("roles", "/admin|tab=Roles|button=New role", (1360, 950), "admin", "A new role from one of 17 templates, with its rights"),
    ("access", "/access", WIDE, "admin", "Requests for rights for a time, and who decided"),
    ("audit-log", "/admin|tab=Audit log", WIDE, "admin", "The audit log of OriSOC"),
    ("catalog", "/integrations|tab=Catalog|wait=1200", (1360, 950), "admin", "Catalog of products that says for each one how far it was tested"),
    ("service-levels", "/report|tab=Service levels", (1360, 850), "admin", "Times of the steps of cases against their targets"),
    ("ai-policy", "/ai-settings|tab=Policy", (1360, 950), "admin", "What may leave for a language model, for each purpose"),
    ("system-health", "/usage", (1360, 900), "admin", "Use of each day, storage and its forecast"),
    ("phone-overview", "/security", PHONE, "analyst", "The overview on a phone"),
    ("phone-alerts", "/alerts", PHONE, "analyst", "Alerts on a phone"),
    ("phone-board", "/boards|link=Analyst", PHONE, "admin", "A board on a phone: the widgets stand below each other"),
    ("phone-compliance", "/compliance|tab=Controls", PHONE, "admin", "Controls on a phone"),
    ("phone-assistant", "/assistant", PHONE, "analyst", "The assistant on a phone"),
]  # fmt: skip


def step(page: Any, text: str) -> None:
    kind, _, value = text.partition("=")
    if kind == "button" or kind == "tab":
        page.get_by_role("button", name=value).first.click()
    elif kind == "link":
        (
            page.locator("main").get_by_role("link", name=value)
            if value
            else page.locator("main table a")
        ).first.click()
    elif kind == "css":
        page.locator(value).first.click()
    elif kind == "type":
        label, _, words = value.partition(":")
        page.get_by_label(label).first.fill(words)
    elif kind == "select":
        label, _, chosen = value.partition(":")
        page.get_by_label(label).first.select_option(chosen)
    elif kind == "key":
        page.keyboard.press(value)
    elif kind == "scroll":
        page.locator(value).first.scroll_into_view_if_needed()
    elif kind == "wait":
        page.wait_for_timeout(int(value))
    page.wait_for_timeout(700)


def main() -> int:
    from PIL import Image
    from playwright.sync_api import Error, sync_playwright

    only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else []
    axe = (
        Path(sys.argv[sys.argv.index("--axe") + 1]).read_text("utf-8")
        if "--axe" in sys.argv
        else ""
    )
    file = IMAGES / "manifest.json"
    known = {i["image"]: i for i in json.loads(file.read_text("utf-8"))["images"]} if only and file.exists() else {}  # fmt: skip
    build = call("GET", "/api/v1/health/live")[1]
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=False, cwd=ROOT).stdout.strip()  # fmt: skip
    version = build.get("version", "") if isinstance(build, dict) else ""
    barriers = 0
    with sync_playwright() as p:
        chrome = next((c for c in ("/usr/bin/google-chrome", "/usr/bin/chromium") if Path(c).exists()), None)  # fmt: skip
        browser = p.chromium.launch(executable_path=chrome, args=["--no-sandbox"])
        pages: dict[str, Any] = {}
        for name, way, (width, height), who, words in SHOTS:
            if only and name not in only:
                continue
            route, *steps = way.split("|")
            if who not in pages:
                role, _, theme = who.partition(":")
                page = browser.new_context(reduced_motion="reduce", timezone_id="UTC").new_page()
                page.set_default_timeout(9000)
                page.goto(BASE)
                if theme:
                    page.evaluate("t => localStorage.setItem('orisoc-theme', t)", theme)
                if role:
                    page.get_by_label("Email").fill(f"{role}@example.com")
                    page.get_by_label("Password").fill(PASSWORD)
                    page.get_by_role("button", name="Sign in", exact=True).click()
                    page.wait_for_selector(".rail")
                pages[who] = page
            page = pages[who]
            entry = {
                "image": f"docs/images/{name}.png", "route": route, "steps": steps, "role": who.partition(":")[0] or "nobody", "theme": who.partition(":")[2] or "sky blue",
                "viewport": f"{width}x{height}", "build": version, "commit": commit, "taken_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "fixture": ORIGIN, "alt": words,
            }  # fmt: skip
            try:
                page.set_viewport_size({"width": width, "height": height})
                page.goto(BASE + route)
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(700)
                for text in steps:
                    step(page, text)
                page.wait_for_load_state("networkidle")
                page.wait_for_function("![...document.querySelectorAll('main *')].some(e => !e.children.length && e.textContent.trim() === 'Loading')", timeout=30000)  # fmt: skip
                picture = Image.open(io.BytesIO(page.screenshot())).convert("RGB")
                picture.quantize(220, dither=Image.Dither.NONE).save(
                    IMAGES / f"{name}.png", optimize=True
                )
            except Error as error:
                entry |= {"skipped": str(error).partition("\n")[0][:200]}
                (IMAGES / f"{name}.png").unlink(missing_ok=True)
            if axe and "skipped" not in entry:
                page.evaluate(axe)
                found = page.evaluate("axe.run(document, {runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']})")["violations"]  # fmt: skip
                entry["barriers"] = [
                    f"{v['id']}: {n['target'][-1]}" for v in found for n in v["nodes"]
                ]
                barriers += len(entry["barriers"])
            known[entry["image"]] = entry
            print(f"{'skip' if 'skipped' in entry else 'ok  '} {name} {entry.get('skipped', '')} {'; '.join(entry.get('barriers', [])[:3])}", flush=True)  # fmt: skip
        browser.close()
    file.write_text(json.dumps({
        "about": "Every picture was taken by scripts/screenshots.py from the running web app. All data on them are invented. A picture shows a page, and no connection to a real product.",
        "images": sorted(known.values(), key=lambda i: i["image"])}, indent=2) + "\n", "utf-8")  # fmt: skip
    print(
        f"{sum('skipped' not in i for i in known.values())} pictures, {sum('skipped' in i for i in known.values())} without one"
        + (f", {barriers} barriers" if axe else "")
    )
    return 1 if barriers else 0


if __name__ == "__main__":
    if not sign_in("admin"):
        sys.exit(1)
    sys.exit(main())
