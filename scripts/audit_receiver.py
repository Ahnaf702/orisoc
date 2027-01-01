#!/usr/bin/env python3
"""The independent receiver for the audit log. Run it on a computer that the administrators of OriSOC
cannot change, with an account of its own.

    AUDIT_RECEIVER_SECRET=... python3 audit_receiver.py --key PUBLIC_KEY --folder /srv/audit \\
        [--listen 0.0.0.0:8787] [--silence 20] [--alert https://chat.example.com/hook]

Every checkpoint is checked (signature, chain, sums) and added to a file that this program only ever
appends to. When nothing arrives for --silence minutes, or something does not fit, it writes to
alerts.ndjson, to the standard error, and to --alert. So somebody hears of it even when OriSOC itself is
silent or was told to be. Put HTTPS in front of it. Back the folder up to a medium that cannot be changed.
It needs verify_evidence.py and verify_audit_log.py in the same folder.
"""

import argparse
import hmac
import json
import os
import sys
import threading
import time
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_audit_log import problems
from verify_evidence import read_key

MAX_BYTES = 256 * 1024 * 1024


class Receiver:
    def __init__(
        self, folder: Path, keys: list[bytes], secret: str, silence: float, alert: str
    ) -> None:
        self.folder, self.keys, self.secret, self.silence, self.alert_url = (
            folder,
            keys,
            secret,
            silence,
            alert,
        )
        self.lock, self.last, self.is_silent = threading.Lock(), time.monotonic(), False
        folder.mkdir(parents=True, exist_ok=True)

    def _file(self, tenant: str) -> Path:
        return self.folder / f"{''.join(c for c in tenant if c.isalnum() or c in '-_')[:40]}.ndjson"

    def _before(self, tenant: str) -> dict | None:
        file = self._file(tenant)
        if not file.exists():
            return None
        last = None
        with file.open(encoding="utf-8") as lines:
            for line in lines:
                last = line
        return json.loads(last)["checkpoint"] if last else None

    def take(self, body: dict) -> tuple[int, dict]:
        point, records = body["checkpoint"], body.get("records")
        with self.lock:
            before = self._before(point["tenant"])
            if (
                before and before["number"] == point["number"]
            ):  # the same one again, after a lost answer
                return (200, {"hash": point["hash"]}) if before["hash"] == point["hash"] else self._refuse(
                    point, "another checkpoint with this number is here already")  # fmt: skip
            points = [before, point] if before else [point]
            found = [p for p in problems(points, records or [], self.keys, {}) if f"Checkpoint {point['number']}:" in p
                     and not (records is None and "records were signed" in p)]  # fmt: skip
            missing = [p for p in found if "never arrived" in p]
            if wrong := [p for p in found if p not in missing]:
                return self._refuse(point, " ".join(wrong))
            with self._file(point["tenant"]).open("a", encoding="utf-8") as out:
                out.write(
                    json.dumps(
                        {"received_at": _now(), "checkpoint": point, "records": records},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                out.flush()
                os.fsync(out.fileno())
            self.last = time.monotonic()
            if self.is_silent:
                self.is_silent = False
                self.alert("over", "Checkpoints arrive again.")
        for text in missing:
            self.alert("missing", f"{point['tenant']}: {text}")
        return 200, {"hash": point["hash"]}

    def _refuse(self, point: dict, why: str) -> tuple[int, dict]:
        self.alert("refused", f"{point['tenant']}: checkpoint {point['number']} was refused: {why}")
        return 409, {"error": why}

    def alert(self, kind: str, text: str) -> None:
        line = json.dumps({"at": _now(), "kind": kind, "text": text})
        print(line, file=sys.stderr, flush=True)
        with (self.folder / "alerts.ndjson").open("a", encoding="utf-8") as out:
            out.write(line + "\n")
        if self.alert_url:
            try:
                urllib.request.urlopen(urllib.request.Request(  # noqa: S310
                    self.alert_url, line.encode(), {"Content-Type": "application/json"}), timeout=10)  # fmt: skip
            except OSError as exc:
                print(f"the alert could not be sent: {exc}", file=sys.stderr, flush=True)

    def watch(self, every: float = 5) -> None:
        while True:
            time.sleep(min(every, max(0.05, self.silence * 60 / 4)))
            if not self.is_silent and time.monotonic() - self.last > self.silence * 60:
                self.alert(
                    "silence",
                    f"No checkpoint of the audit log arrived for {self.silence:g} minutes.",
                )
                self.is_silent = True


def handler(receiver: Receiver) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            given = self.headers.get("Authorization", "")
            if not hmac.compare_digest(given.encode(), f"Bearer {receiver.secret}".encode()):
                return self._answer(401, {"error": "not allowed"})
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 < size <= MAX_BYTES:
                return self._answer(413, {"error": "too large"})
            try:
                status, answer = receiver.take(json.loads(self.rfile.read(size)))
            except (ValueError, KeyError, TypeError) as exc:
                status, answer = 400, {"error": f"cannot be read: {type(exc).__name__}"}
            return self._answer(status, answer)

        def _answer(self, status: int, body: dict) -> None:
            content = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *_: object) -> None:
            """Alerts are enough."""

    return Handler


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--key", required=True, action="append", help="again for each key, after a change of keys"
    )
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--listen", default="127.0.0.1:8787")
    parser.add_argument("--silence", type=float, default=20, help="minutes")
    parser.add_argument("--alert", default="", help="an address that gets a JSON message")
    args = parser.parse_args()
    secret = os.environ.get("AUDIT_RECEIVER_SECRET", "")
    if len(secret) < 20:
        print("Set AUDIT_RECEIVER_SECRET to at least 20 characters.", file=sys.stderr)
        return 2
    receiver = Receiver(
        args.folder, [read_key(k) for k in args.key], secret, args.silence, args.alert
    )
    threading.Thread(target=receiver.watch, daemon=True).start()
    host, _, port = args.listen.rpartition(":")
    print(f"Listening on {args.listen}, writing to {args.folder}", file=sys.stderr, flush=True)
    ThreadingHTTPServer((host, int(port)), handler(receiver)).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
