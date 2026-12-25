"""The documents name every setting, parser and rule, and their links work."""

import re
from pathlib import Path

import pytest

from app.core.config import Settings
from app.siem.inputs import INPUTS
from app.siem.parsers import REGISTRY
from tools.generate_docs import outdated

ROOT = Path(__file__).resolve().parents[3]
PAGES = [
    path
    for folder in ("", "docs", "ansible", "agents", "certs")
    for path in sorted((ROOT / folder).glob("*.md"))
]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def example_settings() -> set[str]:
    return set(re.findall(r"^#? ?([A-Z][A-Z0-9_]+)=", read(".env.example"), re.M))


def test_every_setting_is_used_and_explained() -> None:
    compose = "".join(path.read_text() for path in ROOT.glob("docker-compose*.yml"))
    used = set(re.findall(r"\$\{([A-Z][A-Z0-9_]+)", compose))
    explained = set(re.findall(r"`([A-Z][A-Z0-9_]+)`", read("docs/CONFIGURATION.md")))
    settings = example_settings()
    collector = set(re.findall(r"^([A-Z_]+)=", read("collector.env.example"), re.M))
    # The version is the name of the release, which the command "vigitara" sets.
    assert used - settings - collector == {"VIGITARA_VERSION"}, "missing in .env.example"
    # Docker Compose and scripts/backup.sh read these themselves.
    others = {"COMPOSE_FILE", "COMPOSE_PROFILES", "BACKUP_PASSPHRASE_FILE"}
    assert settings - used - others == set(), "not passed on by docker-compose.yml"
    assert settings - explained == set(), "missing in docs/CONFIGURATION.md"


def test_documented_defaults_are_the_real_ones() -> None:
    fields = Settings.model_fields
    rows = re.findall(r"^\| (`[A-Z].*?) \| (.*?) \|", read("docs/CONFIGURATION.md"), re.M)
    checked = 0
    for names, values in rows:
        keys = re.findall(r"`([A-Z0-9_]+)`", names)
        defaults = [value.strip() for value in values.split(", ")]
        if len(keys) != len(defaults):
            continue
        for key, documented in zip(keys, defaults, strict=True):
            field = fields.get(key.lower())
            if field is None or not re.fullmatch(r"[\d.]+|true|false", documented):
                continue
            assert documented == str(field.default).lower().removesuffix(".0"), key
            checked += 1
    assert checked > 20


def test_every_format_and_input_is_documented() -> None:
    sources = read("docs/CONNECTOR_CATALOG.md")
    assert [p.title for p in REGISTRY.values() if f"| {p.title} |" not in sources] == []
    assert [i.title for i in INPUTS.values() if f"| {i.title} |" not in sources] == []


def test_generated_documents_are_up_to_date() -> None:
    assert [path.name for path, _ in outdated()] == [], "run python -m tools.generate_docs"


def anchors(text: str) -> set[str]:
    titles = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", text, flags=re.S), re.M)
    return {re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-") for title in titles}


@pytest.mark.parametrize("page", PAGES, ids=lambda path: str(path.relative_to(ROOT)))
def test_links_work(page: Path) -> None:
    text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
    for target in re.findall(r"\]\((?!https?:|mailto:)([^)\s]+)\)", text):
        name, _, anchor = target.partition("#")
        file = (page.parent / name).resolve() if name else page
        assert file.exists(), target
        if anchor:
            assert anchor in anchors(file.read_text(encoding="utf-8")), target
