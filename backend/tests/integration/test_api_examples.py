"""The examples for programs, run as they stand against a real server with a token of their own."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import REPO_ROOT
from tests.integration.test_compliance import API, Headers
from tests.integration.test_mcp import _serve

FOLDER = REPO_ROOT / "docs" / "api" / "examples"


@pytest.fixture(scope="module")
def place(client: TestClient, as_admin: Headers) -> dict[str, str]:
    made = client.post(
        f"{API}/api-tokens",
        headers=as_admin,
        json={
            "name": "examples",
            "days": 1,
            "permissions": [
                "reports:read",
                "exports:read",
                "cases:read",
                "alerts:read",
                "logs:read",
            ],
        },
    )
    _, url = _serve(client.app)
    return {
        **os.environ,
        "ORISOC_URL": url,
        "ORISOC_TOKEN": made.json()["value"],
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
    }


def run(command: list[str], place: dict[str, str]) -> str:
    done = subprocess.run(  # noqa: S603
        command, env=place, capture_output=True, text=True, timeout=60, check=False
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_curl(place: dict[str, str], tmp_path: Path) -> None:
    first = run(["/bin/sh", str(FOLDER / "report.sh"), str(tmp_path / "a.pdf")], place)
    again = run(["/bin/sh", str(FOLDER / "report.sh"), str(tmp_path / "b.pdf")], place)
    assert (tmp_path / "a.pdf").read_bytes().startswith(b"%PDF")
    assert first.split()[0] == again.split()[0]  # the same key, the same report


def test_python(place: dict[str, str]) -> None:
    assert (
        run([sys.executable, str(FOLDER / "long_search.py"), "host:anything", "3"], place)
        .strip()
        .splitlines()[-1]
        .startswith("all ")
    )


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not here")
def test_javascript(place: dict[str, str]) -> None:
    assert "urgent alerts wait" in run(
        [str(shutil.which("node")), str(FOLDER / "urgent_alerts.mjs")], place
    )
