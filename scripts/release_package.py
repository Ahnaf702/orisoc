#!/usr/bin/env python3
"""A package for an update without an internet connection, with a list of what is inside.

    python3 scripts/release_package.py build --key release.key [--images] [--out DIR]
    python3 scripts/release_package.py new-key release.key
    python3 scripts/verify_evidence.py orisoc-0.6.0.zip --key PUBLIC_KEY     on the other side

The package holds the source of this commit, a software bill of materials (CycloneDX 1.5) made from
the lock files, the record of how it was built, and with --images the container images. Everything
is in one signed list, so a file that was changed on the way shows.

The signature says who has the key, and that nothing changed since. It does not say that somebody
independent built it: for that, build it twice and compare the sums of source.tar.
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGES = ("clickhouse/clickhouse-server:26.8", "postgres:18-alpine")


def _run(*command: str) -> str:
    return subprocess.run(
        command, cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()


def python_parts(text: str) -> list[dict[str, object]]:
    """Names, versions and sums of requirements.lock."""
    found = []
    for block in re.split(r"\n(?=[a-zA-Z0-9])", text):
        head = re.match(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;\\]+)", block)
        if head:
            name, version = head[1].lower().replace("_", "-"), head[2]
            hashes = [
                {"alg": "SHA-256", "content": h}
                for h in re.findall(r"sha256:([0-9a-f]{64})", block)
            ]
            found.append({"type": "library", "name": name, "version": version,
                          "purl": f"pkg:pypi/{name}@{version}", "hashes": hashes})  # fmt: skip
    return found


def javascript_parts(lock: dict[str, dict[str, dict[str, object]]]) -> list[dict[str, object]]:
    found = []
    for path, facts in lock.get("packages", {}).items():
        if not path or facts.get("dev") or facts.get("link"):
            continue
        name = path.rpartition("node_modules/")[2]
        part: dict[str, object] = {"type": "library", "name": name, "version": facts["version"],
                                   "purl": f"pkg:npm/{name.replace('@', '%40')}@{facts['version']}"}  # fmt: skip
        if str(facts.get("integrity", "")).startswith("sha512-"):
            digest = base64.b64decode(str(facts["integrity"])[7:]).hex()
            part["hashes"] = [{"alg": "SHA-512", "content": digest}]
        found.append(part)
    return found


def bill(version: str) -> dict[str, object]:
    parts = python_parts((ROOT / "backend/requirements.lock").read_text())
    parts += javascript_parts(json.loads((ROOT / "frontend/package-lock.json").read_text()))
    parts += [{"type": "container", "name": n.partition(":")[0], "version": n.partition(":")[2],
               "purl": f"pkg:docker/{n.replace(':', '@')}"} for n in IMAGES]  # fmt: skip
    # The same parts give the same number.
    number = uuid.uuid5(uuid.NAMESPACE_URL, f"orisoc:{version}:{json.dumps(parts, sort_keys=True)}")
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{number}", "version": 1,
            "metadata": {"component": {"type": "application", "name": "OriSOC", "version": version}},
            "components": sorted(parts, key=lambda p: (str(p["purl"])))}  # fmt: skip


def build(options: argparse.Namespace) -> Path:
    if _run("git", "status", "--porcelain"):
        sys.exit("There are changes that are in no commit. A package has to belong to one.")
    found = re.search(r'__version__ = "([^"]+)"', (ROOT / "backend/app/__init__.py").read_text())
    version, commit = found[1] if found else "0", _run("git", "rev-parse", "HEAD")
    target = Path(options.out) / f"orisoc-{version}.zip"
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        # git archive writes the same bytes for the same commit.
        subprocess.run(["git", "archive", "--format=tar", f"--prefix=orisoc-{version}/", "-o",
                        str(work / "source.tar"), commit], cwd=ROOT, check=True)  # fmt: skip
        (work / "sbom.cdx.json").write_text(json.dumps(bill(version), indent=1) + "\n")
        (work / "provenance.json").write_text(json.dumps({
            "version": version, "commit": commit, "commit_time": _run("git", "show", "-s", "--format=%cI", commit),
            "built_at": datetime.now(UTC).isoformat(), "built_on": platform.platform(),
            "built_by": os.environ.get("GITHUB_WORKFLOW_REF", "by hand"),
            "command": "scripts/release_package.py build", "with_images": options.images}, indent=1) + "\n")  # fmt: skip
        if options.images:
            own = [f"orisoc-backend:{version}", f"orisoc-frontend:{version}"]
            subprocess.run(
                ["docker", "save", "-o", str(work / "images.tar"), *IMAGES, *own], check=True
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        pack(sorted(work.iterdir()), target, Path(options.key), {"kind": "release", "version": version,
                                                                "commit": commit})  # fmt: skip
    return target


def pack(files: list[Path], target: Path, key_file: Path, about: dict[str, str]) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key_file.read_text().strip()))
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    listed = []
    for file in files:
        digest = hashlib.sha256()
        with file.open("rb") as content:
            while part := content.read(1024 * 1024):
                digest.update(part)
        listed.append(
            {"name": file.name, "bytes": file.stat().st_size, "sha256": digest.hexdigest()}
        )
    manifest = json.dumps({
        "format": "orisoc-evidence-1", "tenant": "release", "signed_at": datetime.now(UTC).isoformat(),
        "key_id": hashlib.sha256(public).hexdigest()[:16], **about, "files": listed}, indent=1).encode() + b"\n"  # fmt: skip
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as package:
        for file in files:
            package.write(file, file.name)
        package.writestr("MANIFEST.json", manifest)
        package.writestr("MANIFEST.sig", base64.b64encode(key.sign(manifest)) + b"\n")
    print(f"{target}\nPublic key: {base64.b64encode(public).decode()}")


def new_key(path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    if path.exists():
        sys.exit(f"{path} exists already.")
    key = Ed25519PrivateKey.generate()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(
            base64.b64encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
            + b"\n"
        )
    public = base64.b64encode(
        key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode()
    print(f"Keep {path} outside of every repository. Public key for the others: {public}")


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("build")
    one.add_argument("--key", required=True)
    one.add_argument("--images", action="store_true")
    one.add_argument("--out", default="dist")
    commands.add_parser("new-key").add_argument("path", type=Path)
    options = parser.parse_args()
    if options.command == "new-key":
        new_key(options.path)
    else:
        build(options)


if __name__ == "__main__":
    main()
