"""Pack the parts of a checkout that a server needs. Runs on the machine that runs Ansible.

Prints {"name": "0.4.0-3f2a9c1b", "path": "/tmp/.../orisoc.tar.gz"}. The name depends only on
the content. Local settings, secrets and build results are left out.
"""

import gzip
import hashlib
import json
import re
import sys
import tarfile
import tempfile
from pathlib import Path

# Documents are not part of it: a changed text would otherwise restart every service.
PARTS = ("backend", "clickhouse", "postgres", "rules", "normalizers", "integrations", "compliance", "reporting",
         "playbooks", "frontend",
         "scripts", "monitoring", "high-availability", "docker-compose.cluster.yml",
         "docker-compose.yml", "docker-compose.tls.yml", "docker-compose.cold-s3.yml",
         "docker-compose.cold-local.yml", "docker-compose.remote.yml",
         "docker-compose.collector.yml", "docker-compose.local-ai.yml", ".dockerignore",
         ".env.example", "LICENSE")  # fmt: skip
SKIP = {"node_modules", "dist", "__pycache__", ".venv", "venv", ".pytest_cache", ".mypy_cache",
        ".ruff_cache", ".coverage", "htmlcov", ".env", ".DS_Store", "tests",
        "benchmarks", "README.md"}  # fmt: skip
SECRET = re.compile(r"\.(key|pem|crt|csr|p12|vault)$")


def files(root: Path) -> list[Path]:
    found: list[Path] = []
    for part in PARTS:
        path = root / part
        found += [path] if path.is_file() else path.rglob("*")
    return sorted(
        f for f in found
        if f.is_file() and not f.is_symlink() and not SKIP & set(f.relative_to(root).parts)
        and not SECRET.search(f.name)
    )  # fmt: skip


def main() -> None:
    root = Path(sys.argv[1]).resolve()
    if not (root / "docker-compose.yml").is_file():
        sys.exit(f"{root} is not an OriSOC checkout.")
    version = re.search(r'__version__ = "([^"]+)"', (root / "backend/app/__init__.py").read_text())
    digest = hashlib.sha256()
    target = Path(tempfile.mkdtemp(prefix="orisoc-")) / "orisoc.tar.gz"
    with (
        gzip.GzipFile(target, "wb", mtime=0) as zipped,
        tarfile.open(fileobj=zipped, mode="w") as archive,
    ):
        for file in files(root):
            info = tarfile.TarInfo(str(file.relative_to(root)))
            executable = file.suffix == ".sh"
            info.size, info.mode = file.stat().st_size, 0o755 if executable else 0o644
            digest.update(f"{info.name}\0{info.size}\0{info.mode}\0".encode())
            digest.update(file.read_bytes())
            with file.open("rb") as content:
                archive.addfile(info, content)
    name = f"{version[1] if version else '0'}-{digest.hexdigest()[:12]}"
    print(json.dumps({"name": name, "path": str(target)}))


if __name__ == "__main__":
    main()
