"""Reads the packs of obligations, the controls and the audit programs, and checks that they fit.

    python -m app.compliance.packs

Every clause is a proposal in our own words. It counts for an organization only after its own people
approved it: see obligations.py.
"""

import hashlib
import json
import re
import sys
from datetime import date
from functools import lru_cache
from typing import Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.config import REPO_ROOT, Severity

DIRECTORY = REPO_ROOT / "compliance"
Stage = Literal["initial", "intermediate", "final"]
Force = Literal["mandatory", "recommended", "information"]
Authority = Literal["law", "regulation", "contract", "assurance", "standard", "guidance", "policy"]


class Conditions(BaseModel):
    """What a clause asks beyond the control itself. Each is judged on its own, so one measurement
    can be enough for one clause and too little for another."""

    model_config = ConfigDict(extra="forbid")
    retention_days: int | None = Field(default=None, ge=1, le=36_500)
    review_hours: int | None = Field(default=None, ge=1, le=8760)
    fix_days: int | None = Field(default=None, ge=1, le=3650)
    idle_days: int | None = Field(default=None, ge=1, le=3650)
    valid_days: int | None = Field(default=None, ge=1, le=3650)  # the evidence is not older

    def given(self) -> dict[str, int]:
        return {k: v for k, v in self.model_dump().items() if v is not None}


class Duty(BaseModel):
    """To tell an authority about an incident. Hours are counted from the moment that `clock` names."""

    model_config = ConfigDict(extra="forbid")
    recipient: str
    clock: Literal["occurred", "aware", "classified"]
    severity: Severity
    stages: dict[Stage, int] = Field(min_length=1)


class Clause(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=60)
    title: str = Field(min_length=3, max_length=400)
    force: Force
    controls: list[str]
    conditions: Conditions = Conditions()
    duty: Duty | None = None
    note: str = ""
    unconfirmed: list[str] = []  # parts that we could not check


class Instrument(BaseModel):
    """A law, guideline, contract or standard in one edition."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,40}$")
    name: str
    edition: str
    issuer: str
    url: str
    authority: Authority
    services: list[str]
    published: date | None = None
    published_note: str = ""
    effective: date | None = None
    deadline: date | None = None
    supersedes: str = ""
    transition: str = ""
    checked: Literal["publisher", "secondary", "none"]
    checked_at: date | None = None
    licensed: bool = False  # the text is sold or needs an agreement
    note: str = ""
    clauses: list[Clause]

    @model_validator(mode="after")
    def _open_numbers(self) -> Self:
        """When nobody compared a text with its publisher, its numbers wait for somebody who does."""
        for clause in self.clauses:
            if (
                self.checked == "none"
                and not clause.unconfirmed
                and (clause.duty or clause.conditions.given())
            ):
                clause.unconfirmed = ["Nobody compared this number with the text of the publisher."]
        return self


class Pack(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    version: str
    jurisdictions: list[str]  # * is everywhere
    asks: list[str]  # questions before somebody decides whether it applies
    instruments: list[Instrument]


class ControlDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Z]{2,4}-\d{2}$")
    title: str
    purpose: str
    risk: str
    critical: bool = False
    kind: Literal["preventive", "detective", "corrective"]
    nature: Literal["automated", "manual", "hybrid"]
    check: str = ""
    every_hours: int
    valid_days: int
    fix_days: int
    owner: str
    reviewer: str
    population: str
    target: float
    test: str
    needs: list[str]
    parts: dict[Literal["customer", "platform", "host"], str]

    @property
    def sha(self) -> str:
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()[:16]


class ProgramStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str
    procedure: str
    population: str = ""  # a name of app/compliance/populations.py
    controls: list[str] = []


class Program(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    steps: list[ProgramStep] = Field(min_length=1)


def _read(name: str) -> Any:
    return yaml.safe_load((DIRECTORY / name).read_text("utf-8"))


@lru_cache
def packs() -> tuple[Pack, ...]:
    return tuple(Pack(**yaml.safe_load(p.read_text("utf-8")))
                 for p in sorted((DIRECTORY / "packs").glob("*.yml")))  # fmt: skip


@lru_cache
def controls() -> dict[str, ControlDefinition]:
    return {c["id"]: ControlDefinition(**c) for c in _read("controls.yml")["controls"]}


@lru_cache
def programs() -> dict[str, Program]:
    return {p["id"]: Program(**p) for p in _read("programs.yml")["programs"]}


def instrument(pack_id: str, instrument_id: str) -> tuple[Pack, Instrument] | None:
    return next(((p, i) for p in packs() for i in p.instruments
                 if p.id == pack_id and i.id == instrument_id), None)  # fmt: skip


def problems() -> list[str]:
    from app.compliance.checks import CHECKS
    from app.compliance.populations import POPULATIONS

    found, seen, known = [], set[str](), controls()
    for control in known.values():
        if (control.nature == "manual") == bool(control.check):
            found.append(f"{control.id}: a manual control has no check, and every other one has")
        if control.check and control.check not in CHECKS:
            found.append(f"{control.id}: there is no check {control.check}")
    for pack in packs():
        for item in pack.instruments:
            where = f"{pack.id}/{item.id}"
            if item.id in seen:
                found.append(f"{where} is here twice")
            seen.add(item.id)
            if item.checked != "none" and not item.checked_at:
                found.append(f"{where}: say when somebody looked")
            if item.url and not re.match(r"^https?://", item.url):
                found.append(f"{where}: the address is not one")
            for number, clause in enumerate(item.clauses):
                if clause.id in {c.id for c in item.clauses[:number]}:
                    found.append(f"{where} {clause.id} is here twice")
                if clause.force != "information" and not clause.controls:
                    found.append(f"{where} {clause.id} names no control")
                found += [f"{where} {clause.id}: there is no control {c}"
                          for c in clause.controls if c not in known]  # fmt: skip
    for program in programs().values():
        for step in program.steps:
            if step.population and step.population not in POPULATIONS:
                found.append(f"{program.id}: there is no population {step.population}")
            found += [
                f"{program.id}: there is no control {c}" for c in step.controls if c not in known
            ]
    return found


def main() -> int:
    found = problems()
    for text in found:
        print(text, file=sys.stderr)
    clauses = [c for p in packs() for i in p.instruments for c in i.clauses]
    print(f"{len(packs())} packs, {sum(len(p.instruments) for p in packs())} instruments, {len(clauses)} "
          f"clauses, {len(controls())} controls, {len(programs())} programs, {len(found)} problems")  # fmt: skip
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
