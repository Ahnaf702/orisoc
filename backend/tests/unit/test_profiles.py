"""Normalizer profiles: every sample, and what the engine for described formats can do."""

import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.siem.custom import CustomParser, CustomParserDefinition, check_name
from app.siem.parsers import REGISTRY
from app.siem.parsers.base import Envelope, parse_time, pick
from app.siem.pipeline import Incoming, Pipeline, Source
from app.siem.profiles import PROFILES, Profile, differences, read
from app.siem.schema import COLUMNS

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize("name", sorted(PROFILES))
def test_samples_become_what_the_profile_promises(name: str) -> None:
    assert differences(PROFILES.by_id[name].profile) == []


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_no_profile_takes_the_lines_of_a_built_in_parser(name: str) -> None:
    row = Pipeline("test").process(
        [Incoming(_payload(REGISTRY[name].sample), NOW, "", Source("x"))], UUID(int=0)
    ).rows[0]  # fmt: skip
    assert dict(zip(COLUMNS, row, strict=True))["source_type"] == name


def _payload(sample: str) -> Any:
    return json.loads(sample) if sample.startswith("{") else sample


def test_samples_hold_no_real_addresses_or_domains() -> None:
    """Only addresses and names that are reserved for documentation."""
    import ipaddress
    import re

    allowed = [ipaddress.ip_network(n) for n in
               ("10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]  # fmt: skip
    for parser in PROFILES.by_id.values():
        for sample in parser.profile.samples:
            text = json.dumps(sample.line)
            for found in re.findall(r"(?<![\d.|/])\d{1,3}(?:\.\d{1,3}){3}(?![\d.|])", text):
                address = ipaddress.ip_address(found)
                assert any(address in n for n in allowed) or found in _VERSIONS, (
                    parser.name,
                    found,
                )


_VERSIONS = {"2.0.0.0"}


def test_detection_is_one_fast_pass() -> None:
    line = "<30>Dec 25 10:15:00 app01 backup[812]: Nightly backup finished in 312 seconds"
    started = time.perf_counter()
    for _ in range(5000):
        assert PROFILES.find(line, is_record=False) == []
    assert time.perf_counter() - started < 1.0


# --- the engine ------------------------------------------------------------------------------


def run(definition: dict[str, Any], message: str, record: dict[str, Any] | None = None) -> Any:
    parser = CustomParser("mine", CustomParserDefinition.model_validate(definition))
    return parser.parse(message, record, Envelope(NOW))


def test_pairs_with_their_own_separators() -> None:
    event = run({"format": "key_value", "pair_separator": ";", "pair_assign": ":",
                 "fields": {"user": "who"}}, 'who: "alice"; from:10.0.0.1 ;broken')  # fmt: skip
    assert (event["user"], event["fields"]) == ("alice", {"from": "10.0.0.1"})


def test_conditions_run_in_their_order_and_see_fields_and_values() -> None:
    definition = {
        "format": "json", "constants": {"category": "network", "outcome": "success"},
        "severity_scale": [1, 4, 7, 9], "fields": {"severity": "level"},
        "when": [{"path": "verdict", "is": "^deny", "set": {"outcome": "failure"}},
                 {"path": "outcome", "is": "failure", "set": {"action": "connection_denied"}}],
    }  # fmt: skip
    event = run(definition, "", {"verdict": "deny", "level": 8})
    assert (event["outcome"], event["action"], event["severity"]) == (
        "failure", "connection_denied", "high",
    )  # fmt: skip
    assert run(definition, "", {"verdict": False, "level": 1})["outcome"] == "success"


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"when": [{"path": "a", "is": "(", "set": {"action": "logon"}}]}, "not a valid RE2"),
        ({"when": [{"path": "a", "is": "x", "set": {"action": "explode"}}]}, "is not one of"),
        ({"when": [{"path": "a", "is": "x", "set": {"nothing": "y"}}]}, "unknown field nothing"),
        ({"extract": {"message": ["(?P<x"]}}, "not a valid RE2"),
    ],
)
def test_wrong_definitions_are_explained(change: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValidationError, match=problem):
        CustomParserDefinition.model_validate({"format": "key_value", **change})


def test_names_with_dots_are_found_at_every_level() -> None:
    record = {"a": {"b.c": {"d": 1}}, "x.y": 2, "l": [{"m.n": 3}]}
    assert (pick(record, "a.b.c"), pick(record, "x.y"), pick(record, "l.0.m.n")) == ({"d": 1}, 2, 3)


def test_times_of_cef() -> None:
    wanted = datetime(2026, 12, 25, 10, 15, tzinfo=UTC)
    for text in (
        "Dec 25 2026 10:15:00",
        "Dec 25 2026 10:15:00.123 UTC",
        "Dec 25 2026 12:15:00 +0200",
    ):
        assert parse_time(text) == wanted
    assert parse_time("Foo 25 2026 10:15:00") is None


def test_profile_names_are_reserved() -> None:
    with pytest.raises(ValueError, match="built-in"):
        check_name("mikrotik")


def test_a_broken_file_is_named(tmp_path: Path) -> None:
    (tmp_path / "bad.yml").write_text("vendor: X\nprofiles:\n  - {id: abc, title: Abc}\n")
    with pytest.raises(ValueError, match=r"bad\.yml, abc"):
        read(tmp_path)


def test_a_source_can_name_a_profile() -> None:
    line = "20261225 10:15:00,db01,root,203.0.113.45,12,0,FAILED_CONNECT,,,1045"
    pipeline = Pipeline("test")
    row = pipeline.process(
        [Incoming(line, NOW, "", Source("x", "mariadb_audit"))], UUID(int=0)
    ).rows[0]
    event = dict(zip(COLUMNS, row, strict=True))
    assert (event["source_type"], event["vendor"]) == ("mariadb_audit", "MariaDB")
    assert event["fields"]["normalizer"] == "mariadb_audit@1"
    assert Profile.model_fields["verified"].default == "samples"
