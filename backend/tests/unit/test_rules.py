"""The rule library: every rule is complete, and its own tests pass."""

from pathlib import Path

import pytest

from app.siem.detections import builtin_rules
from app.siem.query import parse_query
from app.siem.rulebook import (
    LibraryRule,
    build_events,
    check,
    coverage,
    evaluate,
    load,
    techniques,
)

RULES = load()


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.code)
def test_rule_passes_its_own_tests(rule: LibraryRule) -> None:
    assert check(rule) == []


def test_library_is_complete() -> None:
    assert len(RULES) >= 119
    assert len({r.id for r in builtin_rules()}) == len(RULES)
    used = {m for r in RULES for m in r.mitre}
    assert set(techniques()) - used <= {"T1562"}, "techniques that nothing uses"
    assert sum(1 for items in coverage(RULES).values() if any(i["rules"] for i in items)) == 14


def test_a_test_that_is_wrong_is_reported(tmp_path: Path) -> None:
    rule = RULES[0].model_copy(update={"tests": RULES[0].tests.model_copy(
        update={"fires": RULES[0].tests.quiet})})  # fmt: skip
    assert len(check(rule)) == len(rule.tests.fires)


@pytest.mark.parametrize(("change", "message"), [
    ("mitre: [T9999]", "is missing in"), ("sources: [nothing]", "is not a source type"),
    ("severity: loud", "severity"), ("false_positives: ''", "false_positives"),
])  # fmt: skip
def test_broken_rule_files_name_the_rule(tmp_path: Path, change: str, message: str) -> None:
    values = {
        "severity": "low", "mitre": "[T1110]", "sources": "[linux]", "description": "text text",
        "false_positives": "none known", "investigation": "look at it", "response": "act",
        "logic": '{query: "action:logon"}', "tests": "{fires: [[{action: logon}]], quiet: [[{action: other}]]}",
    }  # fmt: skip
    key, _, value = change.partition(": ")
    values[key] = value
    body = "\n".join(f"    {k}: {v}" for k, v in values.items())
    (tmp_path / "x.yml").write_text(f"rules:\n  - id: VGT-TEST-001\n    name: Some rule\n{body}\n")
    with pytest.raises(ValueError, match=message) as error:
        load(tmp_path)
    assert "VGT-TEST-001" in str(error.value)


def test_events_of_a_test_end_now() -> None:
    events = build_events([{"action": "logon", "repeat": 3, "every": 10, "vary": "src_ip"}])
    assert [(events[-1]["timestamp"] - e["timestamp"]).total_seconds() for e in events] == [
        20,
        10,
        0,
    ]
    assert len({e["src_ip"] for e in events}) == 3


def test_map_keys_keep_their_case() -> None:
    assert parse_query("fields.LogonType:10")[0].field == "fields.LogonType"
    assert parse_query("USER:alice")[0].field == "user"


def test_rules_agree_with_the_library() -> None:
    rule = next(r for r in RULES if r.code == "VGT-AUTH-001")
    assert not evaluate(
        rule, build_events([{"action": "logon", "outcome": "success", "repeat": 50}])
    )
