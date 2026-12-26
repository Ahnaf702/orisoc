"""Normalizer profiles: the formats of vendors, described in the files of normalizers/.

Usage: python -m app.siem.profiles            check every profile with its samples
       python -m app.siem.profiles --show ID  what the samples of one profile become

A profile says how to recognize a line, what its values mean, and what its samples must become. The
samples are lines written after the vendor's documentation, unless the profile says that they came
from the running product (verified: real). See docs/NORMALIZER_GUIDE.md.
"""

import json
import logging
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import re2
import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import REPO_ROOT
from app.siem.custom import NAME, CustomParser, CustomParserDefinition
from app.siem.parsers.base import REGISTRY, Envelope, Parsed, Record

logger = logging.getLogger(__name__)
PROFILE_DIR = REPO_ROOT / "normalizers"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


class Sample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    line: str | dict[str, Any]
    expect: dict[str, Any] = Field(min_length=2)


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=NAME)
    title: str = Field(min_length=3, max_length=100)
    vendor: str
    product: str
    version: int = Field(default=1, ge=1)
    detect: str = Field(min_length=3)  # RE2, on the whole line or on the compact JSON
    #: samples: written after the documentation. real: taken from the running product.
    verified: Literal["samples", "real"] = "samples"
    covers: str = Field(min_length=5, max_length=300)  # kinds of events, in words
    normalize: CustomParserDefinition
    samples: list[Sample] = Field(min_length=1)


@dataclass(frozen=True)
class ProfileParser:
    """Looks like a built-in parser to the pipeline."""

    profile: Profile
    parser: CustomParser

    @property
    def name(self) -> str:
        return self.profile.id

    @property
    def title(self) -> str:
        return self.profile.title

    @property
    def version(self) -> int:
        return self.profile.version

    @property
    def sample(self) -> str:
        line = self.profile.samples[0].line
        return line if isinstance(line, str) else json.dumps(line, separators=(",", ":"))

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        event = self.parser.parse(message, record, env)
        if event is None:
            return None
        if self.profile.normalize.format not in ("cef", "leef"):
            # For the shared formats, the source type stays, and so do the rules that use it.
            event["vendor"] = event.get("vendor") or self.profile.vendor
            event["product"] = event.get("product") or self.profile.product
        event["fields"]["normalizer"] = f"{self.name}@{self.version}"
        return event


class ProfileSet:
    """All profiles, with one expression that finds the fitting ones in a single pass."""

    def __init__(self, profiles: list[Profile]) -> None:
        self.by_id = {p.id: ProfileParser(p, CustomParser(p.id, p.normalize)) for p in profiles}
        self._order = list(self.by_id.values())
        self._set = re2.Set.SearchSet()
        for profile in profiles:
            self._set.Add(profile.detect)
        if profiles:
            self._set.Compile()

    def __contains__(self, name: object) -> bool:
        return name in self.by_id

    def __iter__(self) -> Iterator[str]:
        return iter(self.by_id)

    def get(self, name: str) -> ProfileParser | None:
        return self.by_id.get(name)

    def find(self, text: str, *, is_record: bool) -> list[ProfileParser]:
        """Those that recognize the text. JSON profiles read records, the others read lines."""
        if not self._order:
            return []
        found = [self._order[i] for i in sorted(self._set.Match(text) or [])]
        return [p for p in found if (p.profile.normalize.format == "json") == is_record]


def read(directory: Path = PROFILE_DIR) -> list[Profile]:
    """Raises ValueError with the file and the profile that is wrong."""
    profiles: list[Profile] = []
    for path in sorted(directory.glob("*.yml")):
        content = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for entry in content.get("profiles", []):
            try:
                profile = Profile.model_validate({"vendor": content.get("vendor", ""), **entry})
                if not profile.vendor:
                    raise ValueError("the vendor is missing")
                re2.compile(profile.detect)
            except (ValueError, re2.error) as exc:
                raise ValueError(f"{path.name}, {entry.get('id', '?')}: {exc}") from exc
            profiles.append(profile)
    names = [p.id for p in profiles]
    if double := next((n for n in names if names.count(n) > 1 or n in REGISTRY), None):
        raise ValueError(f"There are two normalizers named {double}.")
    return profiles


@lru_cache(maxsize=1)
def load() -> ProfileSet:
    return ProfileSet(read())


PROFILES = load()


# --- checks ----------------------------------------------------------------------------------


def results(profile: Profile) -> Iterator[tuple[Sample, dict[str, Any]]]:
    """What the pipeline makes of the samples, without being told which profile to use."""
    from app.siem.pipeline import Incoming, Pipeline, Source
    from app.siem.schema import COLUMNS

    pipeline = Pipeline("test")
    for sample in profile.samples:
        payload = sample.line.strip("\n") if isinstance(sample.line, str) else sample.line
        item = Incoming(payload, NOW, "192.0.2.1", Source("Test"))
        row = pipeline.process([item], UUID(int=0)).rows[0]
        yield sample, dict(zip(COLUMNS, row, strict=True))


def differences(profile: Profile) -> list[str]:
    problems = []
    for number, (sample, row) in enumerate(results(profile), 1):
        used = row["fields"].get("normalizer", row["source_type"])
        if used != f"{profile.id}@{profile.version}":
            problems.append(f"sample {number} was read by {used}")
            continue
        for name, wanted in sample.expect.items():
            found = row["fields"].get(name[7:]) if name.startswith("fields.") else row.get(name)
            found = found.isoformat() if isinstance(found, datetime) else found
            if found != wanted:
                problems.append(f"sample {number}: {name} is {found!r}, not {wanted!r}")
        if row["received_at"] == row["timestamp"] and "timestamp" not in sample.expect:
            problems.append(f"sample {number}: the time of the event was not read")
    return problems


def main(arguments: list[str]) -> int:
    if arguments[:1] == ["--show"]:
        profile = PROFILES.by_id[arguments[1]].profile
        for _, row in results(profile):
            hidden = ("event_id", "retention_days")
            shown = {k: v for k, v in row.items() if v not in ("", 0, {}) and k not in hidden}
            print(json.dumps(shown, indent=2, default=str))
        return 0
    wrong = 0
    for parser in PROFILES.by_id.values():
        for problem in differences(parser.profile):
            wrong += 1
            print(f"{parser.name}: {problem}")
    print(f"{len(PROFILES.by_id)} profiles, {wrong} problems")
    return int(wrong > 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
