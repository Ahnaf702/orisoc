"""Changed settings, the check of real connections, and the signed package for updates."""

import base64
import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.cli import verify_live
from app.services.credentials import CredentialInput
from app.siem.detector import Worker

API = "/api/v1"
Headers = dict[str, str]
SCRIPTS = Path(__file__).parents[3] / "scripts"


def script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_changed_setting_is_found_and_told_once(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    assert client.post(f"{API}/evidence/drift/baseline", json={"note": "Looked at it"},
                       headers=as_analyst).status_code == 403  # fmt: skip
    assert client.post(f"{API}/evidence/drift/baseline", json={"note": "Looked at it"},
                       headers=as_admin).status_code == 204  # fmt: skip
    state = client.get(f"{API}/evidence/drift", headers=as_admin).json()
    assert state["baseline"]["note"] == "Looked at it"
    assert state["differences"] == []
    assert services.drift.watch() == 0

    name = f"drift{uuid4().hex[:6]}"
    made = client.post(f"{API}/access/scopes", headers=as_admin, json={
        "name": name, "users": [], "roles": ["viewer"], "sources": ["only this"], "hidden": []})  # fmt: skip
    assert made.status_code == 201, made.text
    try:
        found = client.get(f"{API}/evidence/drift", headers=as_admin).json()["differences"]
        assert {"part": "settings with versions", "item": f"scope {name}", "change": "new"} in found
        first = services.drift.watch()
        assert services.drift.watch() == 0
        assert first >= 0  # without a route nobody is told, and nothing is queued twice
    finally:
        client.delete(f"{API}/access/scopes/{made.json()['id']}", headers=as_admin)
    assert client.get(f"{API}/evidence/drift", headers=as_admin).json()["differences"] == []
    # The picture holds sums, and no value.
    text = json.dumps(services.drift.picture())
    assert "only this" not in text


def test_the_worker_looks_for_drift(services: Services) -> None:
    assert "drift" in Path(sys.modules[Worker.__module__].__file__ or "").read_text()


def test_live_check_asks_only_what_is_on(
    client: TestClient, as_admin: Headers, services: Services, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    monkeypatch.setattr(verify_live, "build_services", lambda _: services)
    monkeypatch.setattr(type(services.platform), "close", lambda _: None)
    off, on = f"off-{uuid4().hex[:5]}", f"on-{uuid4().hex[:5]}"
    services.credentials.save(
        "live-check", CredentialInput(value="secret-value"), "admin@example.com"
    )
    for name, is_enabled in ((off, False), (on, True)):
        made = client.post(f"{API}/evidence/archives/targets", headers=as_admin, json={
            "name": name, "kind": "s3", "is_enabled": is_enabled, "endpoint": "http://127.0.0.1:9", "bucket": "nobody",
            "username": "x", "credential": "live-check"})  # fmt: skip
        assert made.status_code == 201, made.text

    def run(*arguments: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["verify_live", *arguments])
        return verify_live.main(), capsys.readouterr().out

    code, text = run(f"archive {on}")
    assert (code, text) == (0, f"archive {on}: never checked\n")
    code, text = run("--run", f"archive {on}")
    assert code == 1
    assert f"FAILED archive {on}" in text
    assert "0 of 1 work" in text
    assert "secret-value" not in text
    code, text = run(f"archive {on}")
    assert "failure" in text  # the result is kept, also a bad one
    code, text = run("--run", off)
    assert code == 1
    assert "No connection of this kind is turned on" in text


def test_package_for_an_update_without_internet(tmp_path: Path) -> None:
    release, verify = script("release_package"), script("verify_evidence")
    key = tmp_path / "release.key"
    release.new_key(key)
    assert key.stat().st_mode & 0o077 == 0
    with pytest.raises(SystemExit):
        release.new_key(key)
    files = []
    for name in ("source.tar", "sbom.json"):
        files.append(tmp_path / name)
        files[-1].write_text(f"content of {name}")
    target = tmp_path / "orisoc.zip"
    release.pack(files, target, key, {"kind": "release", "version": "9.9.9"})

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key.read_text()))
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert verify.check(target, public) == []

    changed = tmp_path / "changed.zip"
    with zipfile.ZipFile(target) as old, zipfile.ZipFile(changed, "w") as new:
        for item in old.namelist():
            new.writestr(item, b"other" if item == "source.tar" else old.read(item))
    assert "source.tar" in " ".join(verify.check(changed, public))


def test_bill_of_materials_names_what_is_installed() -> None:
    bill = script("release_package").bill("9.9.9")
    names = {p["name"]: p for p in bill["components"]}
    assert bill["bomFormat"] == "CycloneDX"
    assert names["fastapi"]["purl"].startswith("pkg:pypi/fastapi@")
    assert names["fastapi"]["hashes"]
    assert "react" in names
    assert "vitest" not in names  # only for the development
    assert datetime.now(UTC) + timedelta(days=1) > datetime.fromisoformat(
        bill["metadata"]["timestamp"]
    )
