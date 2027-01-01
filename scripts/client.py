"""A small client for the API, for the scripts in this folder. Needs only the standard library."""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

BASE = next((a for a in sys.argv[1:] if a.startswith("http")), "http://127.0.0.1:8080").rstrip("/")
PASSWORD = os.environ.get("DEMO_PASSWORD", "orisoc-demo-password")
failures = 0


def call(
    method: str, path: str, body: Any = None, token: str = "", headers: dict[str, str] | None = None
) -> tuple[int, Any]:
    """The status, and the reply as JSON, text or bytes."""
    request = urllib.request.Request(BASE + path, method=method)  # noqa: S310
    if body is not None:
        request.data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
            data, status = response.read(), response.status
    except urllib.error.HTTPError as error:
        data, status = error.read(), error.code
    try:
        return status, json.loads(data)
    except ValueError:
        return status, data.decode(errors="replace") if not data.startswith(b"%PDF") else data


def check(name: str, passed: bool, detail: Any = "") -> None:
    global failures
    failures += not passed
    print(f"{'ok  ' if passed else 'FAIL'} {name}{'' if passed else f': {str(detail)[:300]}'}")


def sign_in(user: str) -> str:
    body = {"email": f"{user}@example.com", "password": PASSWORD}
    for _ in range(20):
        status, reply = call("POST", "/api/v1/auth/token", body)
        if status != 429:  # nginx slows down many sign-ins from one address
            break
        time.sleep(1)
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


def finish() -> int:
    print("All checks passed." if not failures else f"{failures} checks failed.")
    return 1 if failures else 0
