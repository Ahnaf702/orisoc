"""What Ansible brings to a server is enough to build and start everything there."""

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def pack() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "pack", ROOT / "ansible/roles/aisoc/files/pack.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_release_holds_everything_that_the_images_copy(pack: ModuleType) -> None:
    dockerfile = (ROOT / "backend/Dockerfile").read_text()
    copied = {
        part.split("/")[0]
        for line in re.findall(r"^COPY (?!--)(.+)$", dockerfile, re.M)
        for part in line.split()[:-1]
    }
    assert len(copied) >= 6
    assert copied <= set(pack.PARTS)
    names = {str(f.relative_to(ROOT)) for f in pack.files(ROOT)}
    assert {"integrations/catalog.csv", "normalizers/identity_and_access.yml"} <= names


def test_a_release_holds_all_variants_of_compose_and_no_secret(pack: ModuleType) -> None:
    variants = {p.name for p in ROOT.glob("docker-compose*.yml")}
    variants -= {"docker-compose.test.yml", "docker-compose.override.yml"}
    assert variants <= set(pack.PARTS)
    names = {f.name for f in pack.files(ROOT)}
    assert not names & {".env", "local.yml", "vault.yml"}
