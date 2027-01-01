"""Checks docs/capabilities.yml, the record of what OriSOC can do, and writes the document from it.

Usage: python -m tools.capabilities            problems and totals; ends with 1 when there is a problem

The record separates three questions that are often mixed up: is it built, how far was it checked, and
is it on. A statement needs something that can be looked at: a path, a test, a right, a setting.
"""

# ruff: noqa: E501  (the sentences of the document)

import re
import sys
from collections import Counter
from datetime import date
from functools import cache
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.config import REPO_ROOT
from app.services.users import PERMISSIONS

FILE = REPO_ROOT / "docs/capabilities.yml"
Implementation = Literal["implemented", "partial", "not_built", "not_applicable"]
Verification = Literal["live", "real_software", "tests", "simulator", "none"]
Activation = Literal["active", "needs_setup", "off_by_default", "none"]
LISTS = ("sources", "tests", "permissions", "settings", "migrations")
BUILT = {"implemented": "Implemented", "partial": "Partial", "not_built": "Not built",
         "not_applicable": "Not applicable"}  # fmt: skip
CHECKED = {"live": "Live", "real_software": "Real software", "tests": "Own tests",
           "simulator": "Simulator", "none": "Nothing"}  # fmt: skip
ACTIVE = {"active": "Yes", "needs_setup": "Needs setup", "off_by_default": "Off", "none": ""}
# Words that only an examiner, a bank or time can justify.
CLAIMS = re.compile(
    r"\b(?:is|are|fully|now) (?:production[- ]ready|certified|(?:SOC 2|PCI|ISO)[\w /-]* compliant)\b",
    re.I,
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Area(_Strict):
    name: str
    owner: str
    rollback: str
    sources: list[str]
    tests: list[str]
    permissions: list[str]
    settings: list[str]
    migrations: list[str]


class Live(_Strict):
    """Who checked it against what. Without this nothing is called live."""

    date: date
    product: str
    by: str


class Capability(_Strict):
    id: str = Field(pattern=r"^\d\d\.\d\d$")
    name: str
    implementation: Implementation
    verification: Verification
    activation: Activation
    since: str
    changed: str = ""
    what: str = ""
    missing: str = ""  # what keeps it from being implemented
    risk: str = ""  # what remains although it is
    owner: str = ""
    rollback: str = ""
    live: Live | None = None
    needs: list[str] = []
    sources: list[str] = []
    tests: list[str] = []
    permissions: list[str] = []
    settings: list[str] = []
    migrations: list[str] = []


class Requirement(_Strict):
    id: str
    text: str
    capabilities: list[str]
    tests: list[str] = []


class Evidence(_Strict):
    date: date
    environment: str
    report: str


class Register(_Strict):
    version: str
    evidence: Evidence
    owners: str
    areas: dict[str, Area]
    requirements: list[Requirement]
    capabilities: list[Capability]

    def values(self, entry: Capability, name: str) -> list[str]:
        """Of the entry, or else of its area."""
        own: list[str] = getattr(entry, name)
        return own or list(getattr(self.areas[entry.id[:2]], name))


def load(text: str | None = None) -> Register:
    return Register(**yaml.safe_load(text if text is not None else FILE.read_text("utf-8")))


@cache
def _read(path: str) -> str:
    return (REPO_ROOT / path).read_text("utf-8")


def _missing_test(name: str) -> bool:
    path, _, function = name.partition("::")
    if not (REPO_ROOT / path).is_file():
        return True
    return bool(function) and not re.search(rf"^\s*def {re.escape(function)}\(", _read(path), re.M)


def problems(register: Register) -> list[str]:
    found: list[str] = []
    counts = Counter(c.id for c in register.capabilities)
    found += [f"{i}: the number is used {n} times" for i, n in counts.items() if n > 1]
    names = Counter(c.name.lower() for c in register.capabilities)
    found += [f"{n}: two entries have this name" for n, count in names.items() if count > 1]
    found += [f"{i}: the entry of version 0.5.0 is gone" for i in sorted(_old() - counts.keys())]
    settings = set(re.findall(r"^#? ?([A-Z][A-Z0-9_]+)=", _read(".env.example"), re.M))

    for name, area in register.areas.items():
        found += [f"area {name}: {p} does not exist" for p in (*area.sources, *area.migrations)
                  if not (REPO_ROOT / p).exists()]  # fmt: skip
        found += [f"area {name}: {t} does not exist" for t in area.tests if _missing_test(t)]
    for c in register.capabilities:
        if c.id[:2] not in register.areas:
            found.append(f"{c.id}: there is no area {c.id[:2]}")
            continue
        found += [f"{c.id}: {p} does not exist" for p in (*c.sources, *c.migrations)
                  if not (REPO_ROOT / p).exists()]  # fmt: skip
        found += [f"{c.id}: the test {t} does not exist" for t in c.tests if _missing_test(t)]
        permissions = register.values(c, "permissions")
        found += [f"{c.id}: there is no right {p}" for p in permissions if p not in PERMISSIONS]
        found += [f"{c.id}: {s} is not in .env.example" for s in register.values(c, "settings")
                  if s not in settings]  # fmt: skip
        found += [f"{c.id}: it needs {n}, which does not exist" for n in c.needs if n not in counts]
        found += [f"{c.id}: {p}" for p in _claims(c)]

    wanted = Counter(r.id for r in register.requirements)
    found += [f"requirement {i}: used {n} times" for i, n in wanted.items() if n > 1]
    for r in register.requirements:
        if not r.capabilities:
            found.append(f"requirement {r.id}: no entry belongs to it")
        found += [
            f"requirement {r.id}: there is no entry {c}" for c in r.capabilities if c not in counts
        ]
        found += [
            f"requirement {r.id}: the test {t} does not exist" for t in r.tests if _missing_test(t)
        ]
    return found


def _old() -> set[str]:
    return {f"{area:02}.{number:02}" for area in range(1, 23) for number in range(1, 11)}


def _claims(c: Capability) -> list[str]:
    """A statement that nothing supports."""
    found = []
    built = c.implementation in ("implemented", "partial")
    if c.implementation == "implemented" and c.verification == "none":
        found.append("it is called implemented, and nothing checked it")
    if c.implementation == "implemented" and c.missing:
        found.append("it is called implemented, and something is missing")
    if c.implementation in ("partial", "not_built") and not c.missing:
        found.append("it does not say what is missing")
    if built and not c.what:
        found.append("it does not say what it does")
    if not built and (c.verification != "none" or c.activation != "none"):
        found.append("it does not exist, so it was not checked and is not on")
    if (c.verification == "live") != (c.live is not None):
        found.append("live needs a date, a product and a person, and only live has them")
    return found


def unsupported(name: str, text: str) -> list[str]:
    """Sentences of a document that promise more than this record can show."""
    return [f"{name}: “{m[0]}”" for m in CLAIMS.finditer(text)
            if not re.search(r"(?i)\b(?:not|no|nobody|never|whether|nothing)\b", text[max(0, m.start() - 60):m.end()])]  # fmt: skip


def totals(register: Register) -> dict[str, int]:
    all_ = register.capabilities
    built = [c for c in all_ if c.implementation in ("implemented", "partial")]
    return {
        "capabilities": len(all_),
        "implemented": sum(c.implementation == "implemented" for c in all_),
        "partial": sum(c.implementation == "partial" for c in all_),
        "not built": sum(c.implementation == "not_built" for c in all_),
        "not applicable": sum(c.implementation == "not_applicable" for c in all_),
        "only with simulators": sum(c.verification == "simulator" for c in built),
        "with real software in containers": sum(c.verification == "real_software" for c in built),
        "live": sum(c.verification == "live" for c in built),
        "off until somebody turns them on": sum(c.activation == "off_by_default" for c in built),
        "waiting for settings": sum(c.activation == "needs_setup" for c in built),
    }


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _paths(names: list[str]) -> str:
    """Files as links. The name of a single test stays visible."""
    return ", ".join(
        f"[{n.partition('::')[2] or n.rstrip('/').split('/')[-1]}](../{n.partition('::')[0]})"
        for n in names
    )


def document(register: Register) -> str:
    t, by_id = totals(register), {c.id: c for c in register.capabilities}
    lines = [
        "# Capability matrix", "",
        f"What OriSOC {register.version} does, what it does not do, and how far each statement was checked. This document is "
        "written from [capabilities.yml](capabilities.yml), which also names owners, rights, settings, migrations and the "
        "way back for each entry. `python -m tools.capabilities` checks it, and so does the pipeline.", "",
        f"Evidence of {register.evidence.date}: {register.evidence.environment} Details are in the "
        "[test report](TEST_REPORT.md).", "",
        "| Total | Entries |", "|---|---|", *(f"| {k[0].upper() + k[1:]} | {n} |" for k, n in t.items()), "",
        "**Three questions, three answers.** *Built*: does the behavior exist? *Checked*: with what? A simulator is a program "
        "that we wrote from public documents, so a real product can still answer in another way. *Active*: does it do "
        "something without you?", "",
        "Entries 01.01 to 22.10 have the numbers of the checklist of version 0.5.0. Later ones are new behavior. Something "
        "that the checklist already had was extended under its old number, so nothing is counted twice.", "",
        "## What was asked for, and where it is", "",
        "| Nr. | Requirement | State | Entries | Tests of its own |", "|---|---|---|---|---|",
    ]  # fmt: skip
    for r in register.requirements:
        states = {by_id[c].implementation for c in r.capabilities if c in by_id}
        worst = next(
            (s for s in ("not_built", "partial", "implemented") if s in states), "not_applicable"
        )
        if worst == "not_built" and states & {"implemented", "partial"}:
            worst = "partial"
        lines.append(
            f"| {r.id} | {_cell(r.text)} | {BUILT[worst]} | {', '.join(r.capabilities)} | {_paths(r.tests)} |"
        )
    for number, area in register.areas.items():
        lines += ["", f"## {number} {area.name}", "", f"Owner: {area.owner}. Way back: {area.rollback}", "",
                  "| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |",
                  "|---|---|---|---|---|---|---|---|"]  # fmt: skip
        for c in register.capabilities:
            if c.id[:2] == number:
                name = c.name + (
                    " **(0.6)**" if register.version[:3] in (c.since[:3], c.changed[:3]) else ""
                )
                look = _paths([*c.sources[:3], *c.tests[:2]])
                lines.append(f"| {c.id} | {_cell(name)} | {BUILT[c.implementation]} | {CHECKED[c.verification]} | "
                             f"{ACTIVE[c.activation]} | {_cell(c.what)} | {_cell(c.missing or c.risk)} | {look} |")  # fmt: skip
    return "\n".join(lines) + "\n"


def main() -> int:
    try:
        register = load()
    except ValidationError as exc:
        print(exc)
        return 1
    found = problems(register)
    for path in (*sorted((REPO_ROOT / "docs").glob("*.md")), REPO_ROOT / "README.md"):
        found += unsupported(path.name, path.read_text("utf-8"))
    print("\n".join(found) or "No problems.")
    for name, count in totals(register).items():
        print(f"{count:5}  {name}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
