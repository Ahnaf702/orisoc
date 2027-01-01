"""Reports and boards while events arrive: how much does the one slow down the other?

    python backend/benchmarks/reporting.py [http://127.0.0.1:8080] [--seconds 40]      needs the demo users

Four rounds against a running installation: events alone, reports alone, both at a planned load, and both
at a peak. Each round measures how long a batch waits for its answer, how long until its last event can be
searched, how long a report takes, and how long a rule that runs each minute needs from the event to the alert. The results are
written to docs/benchmark-reporting-results.json. The events are invented, and stay in the demo.
"""

# ruff: noqa: E501

import json
import platform
import secrets
import statistics
import sys
import threading
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from client import BASE, call, sign_in  # noqa: E402

SECONDS = int(sys.argv[sys.argv.index("--seconds") + 1]) if "--seconds" in sys.argv else 40
BATCH = 500
ROUNDS = (
    ("events alone", 1000, 0),
    ("reports alone", 0, 4),
    ("planned load", 1000, 4),
    ("peak load", 5000, 8),
)
TEMPLATES = ("soc-daily", "soc-weekly", "compliance", "platform")


def spread(values: list[float]) -> dict[str, float]:
    values = sorted(values)
    if not values:
        return {}
    return {"count": len(values), "median": round(statistics.median(values), 3), "p95": round(values[min(len(values) - 1, int(0.95 * len(values)))], 3), "max": round(values[-1], 3)}  # fmt: skip


def send(key: str, lines: str) -> float:
    begun = time.perf_counter()
    request = urllib.request.Request(f"{BASE}/api/v1/logs", data=lines.encode(), headers={"X-OriSOC-Key": key})  # noqa: S310  # fmt: skip
    with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310
        reply.read()
    return time.perf_counter() - begun


def events(mark: str, count: int, **more: Any) -> str:
    now = datetime.now(UTC).isoformat()
    return "\n".join(json.dumps({"timestamp": now, "host": mark, "user": f"u{n % 200}", "src_ip": f"10.9.{n % 250}.{n % 199 + 1}", "category": "network",
                                 "action": "connection_allowed", "outcome": "success", "message": f"benchmark {n}", **more}) for n in range(count))  # fmt: skip


class Round:
    def __init__(self, token: str, key: str, name: str, rate: int, reporters: int) -> None:
        self.token, self.key, self.name, self.rate, self.reporters = (
            token,
            key,
            name,
            rate,
            reporters,
        )
        self.mark = f"bench-{secrets.token_hex(4)}"
        self.sent, self.refused = 0, 0
        self.waits: list[float] = []
        self.lags: list[float] = []
        self.reports: list[float] = []
        self.failed = 0
        self.lock, self.stop = threading.Lock(), threading.Event()

    def _sender(self, part: int, parts: int) -> None:
        number, begun = 0, time.perf_counter()
        gap = BATCH * parts / self.rate
        while not self.stop.is_set():
            try:
                took = send(self.key, events(self.mark, BATCH))
                with self.lock:
                    self.sent += BATCH
                    self.waits.append(took)
            except OSError:
                with self.lock:
                    self.refused += BATCH
            number += 1
            time.sleep(max(0.0, begun + number * gap - time.perf_counter()))

    def _count(self, query: str) -> int:
        now = datetime.now(UTC)
        status, reply = call("POST", "/api/v1/logs/search", {"query": query, "page_size": 1, "range": {
            "start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(minutes=5)).isoformat()}}, self.token)  # fmt: skip
        return int(reply["total"]) if status == 200 else -1

    def _watcher(self) -> None:
        while not self.stop.is_set():
            mark = f"lag-{secrets.token_hex(4)}"
            begun = time.perf_counter()
            try:
                send(self.key, events(mark, 1))
            except OSError:
                continue
            while self._count(f"host:{mark}") < 1 and time.perf_counter() - begun < 60:
                time.sleep(0.2)
            with self.lock:
                self.lags.append(time.perf_counter() - begun)
            self.stop.wait(2)

    def _reporter(self, number: int) -> None:
        while not self.stop.is_set():
            now = datetime.now(UTC)
            begun = time.perf_counter()
            status, run = call("POST", "/api/v1/reporting/runs", {"template": TEMPLATES[number % len(TEMPLATES)], "start": (now - timedelta(days=7)).isoformat(),
                               "end": now.isoformat(), "label": "Synthetic example data"}, self.token)  # fmt: skip
            number += 1
            if status not in (201, 202):
                with self.lock:
                    self.failed += 1
                self.stop.wait(1)
                continue
            while run["status"] in ("queued", "running"):
                time.sleep(0.2)
                run = call("GET", f"/api/v1/reporting/runs/{run['id']}", None, self.token)[1]
            with self.lock:
                self.failed += run["status"] != "draft"
                self.reports.append(time.perf_counter() - begun)

    def _detection(self) -> float | None:
        """From the last event of a guessed password to its alert."""
        address = f"198.18.{secrets.randbelow(256)}.{secrets.randbelow(250) + 2}"  # Of its own, so that it opens a new alert
        user = f"bench-{secrets.token_hex(3)}"
        begun = datetime.now(UTC)
        send(self.key, events(user, 8, category="authentication", action="logon", outcome="failure", user=user, src_ip=address))  # fmt: skip
        send(self.key, events(user, 1, category="authentication", action="logon", outcome="success", user=user, src_ip=address))  # fmt: skip
        sent = time.perf_counter()
        while time.perf_counter() - sent < 300:
            found = call("GET", f"/api/v1/alerts?search={user}", None, self.token)[1].get("alerts", [])  # fmt: skip
            if [a for a in found if a["created_at"] >= begun.isoformat()[:19]]:
                return round(time.perf_counter() - sent, 1)
            time.sleep(1)
        return None

    def run(self) -> dict[str, Any]:
        parts = max(1, self.rate // 1500)
        work = [threading.Thread(target=self._watcher)]
        if self.rate:
            work += [threading.Thread(target=self._sender, args=(n, parts)) for n in range(parts)]
        work += [threading.Thread(target=self._reporter, args=(n,)) for n in range(self.reporters)]
        for thread in work:
            thread.start()
        begun = time.perf_counter()
        detection = self._detection()
        self.stop.wait(max(0.0, SECONDS - (time.perf_counter() - begun)))
        self.stop.set()
        for thread in work:
            thread.join()
        seconds = time.perf_counter() - begun
        caught_up = time.perf_counter()
        while (stored := self._count(f"host:{self.mark}")) < self.sent and time.perf_counter() - caught_up < 120:  # fmt: skip
            time.sleep(0.5)
        return {
            "round": self.name, "seconds": round(seconds, 1), "events_sent": self.sent, "events_a_second": round(self.sent / seconds), "asked_for": self.rate,
            "events_refused": self.refused, "events_stored": stored, "seconds_to_catch_up": round(time.perf_counter() - caught_up, 1),
            "answer_to_a_batch_seconds": spread(self.waits), "until_searchable_seconds": spread(self.lags), "reports_at_once": self.reporters,
            "report_seconds": spread(self.reports), "reports_failed": self.failed, "event_to_alert_seconds": detection,
        }  # fmt: skip


def main() -> int:
    token = sign_in("admin")
    status, made = call("POST", "/api/v1/sources", {"name": f"Benchmark {secrets.token_hex(3)}", "parser": "json", "transport": "http"}, token)  # fmt: skip
    if status != 201:
        print(made)
        return 1
    results = []
    for name, rate, reporters in ROUNDS:
        results.append(Round(token, made["key"], name, rate, reporters).run())
        print(json.dumps(results[-1]), flush=True)
    version = call("GET", "/api/v1/evidence/drift", None, token)[1]["version"]
    (ROOT / "docs/benchmark-reporting-results.json").write_text(json.dumps({
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"), "computer": f"{platform.machine()}, {__import__('os').cpu_count()} processors, one virtual machine with everything on it",
        "note": "Invented events, one tenant, demo data. No statement about other computers.", "version": version, "rounds": results}, indent=2) + "\n")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
