"""Sigma rules, written for these tests, and what becomes of them."""

from typing import Any

import pytest
import yaml

from app.core.errors import BadRequestError
from app.siem.matcher import compile_query
from app.siem.sigma import read

DOWNLOAD: dict[str, Any] = {
    "title": "Download with a system program",
    "id": "5d1b2c3a-0000-4000-8000-000000000001",
    "status": "test", "author": "Test author", "license": "DRL-1.1", "modified": "2026-05-01",
    "level": "high", "tags": ["attack.command-and-control", "attack.t1105"],
    "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {
        "selection_name": {"Image|endswith": ["\\certutil.exe", "\\bitsadmin.exe"]},
        "selection_option": {"CommandLine|contains": ["urlcache", "/transfer"]},
        "filter": {"ParentImage|endswith": "\\updater.exe"},
        "condition": "all of selection_* and not filter",
    },
    "falsepositives": ["Software distribution"],
}  # fmt: skip


def convert(**changes: Any) -> Any:
    return read(yaml.safe_dump({**DOWNLOAD, **changes}, sort_keys=False), "x.yml")[0]


def detect(**selection: Any) -> Any:
    return convert(detection={"s": selection, "condition": "s"})


def event(**values: Any) -> dict[str, Any]:
    return {"action": "process_start", "source_type": "windows", "process": "certutil.exe",
            "process_path": "C:\\Windows\\certutil.exe", "raw": "", "fields": {},
            "command_line": "certutil -urlcache -f http://x", "parent_process": "cmd.exe",
            **values}  # fmt: skip


def test_a_supported_rule_finds_the_same() -> None:
    found = convert()
    assert found.problems == []
    assert found.rule
    rule = found.rule
    assert (rule.name, rule.severity, rule.mitre, rule.sources, rule.is_enabled) == (
        "Download with a system program", "high", ["T1105"], ["windows"], False)  # fmt: skip
    assert rule.origin["license"] == "DRL-1.1"
    assert rule.origin["author"] == "Test author"
    assert rule.origin["revision"] == "2026-05-01"
    assert "certutil.exe" in rule.origin["text"], "the original is kept"
    test = compile_query(rule.logic.query)
    assert test(event())
    assert test(event(process="bitsadmin.exe", command_line="bitsadmin /TRANSFER a"))
    assert not test(event(command_line="certutil -dump"))
    assert not test(event(parent_process="updater.exe"))
    assert not test(event(process="other.exe"))
    assert not test(event(source_type="linux"))


@pytest.mark.parametrize(("condition", "expected"), [
    ("a and b", False), ("a or b", True), ("a and not b", True), ("not (a and b)", True),
    ("1 of them", True), ("all of them", False), ("b or (a and not (b or c))", True),
])  # fmt: skip
def test_conditions(condition: str, expected: bool) -> None:
    parts = {"a": {"CommandLine|contains": "urlcache"}, "b": {"CommandLine|contains": "nothing"},
             "c": {"Image|endswith": "\\cmd.exe"}}  # fmt: skip
    found = convert(detection={**parts, "condition": condition})
    assert found.problems == []
    assert compile_query(found.rule.logic.query)(event()) is expected


@pytest.mark.parametrize(("selection", "values", "expected"), [
    ({"CommandLine|contains|all": ["urlcache", "http"]}, {}, True),
    ({"CommandLine|contains|all": ["urlcache", "ftp"]}, {}, False),
    ({"CommandLine|contains": "a b"}, {"command_line": "x a b y"}, True),
    ({"CommandLine|contains|windash": " -f "}, {"command_line": "certutil /f x"}, True),
    ({"CommandLine": "*100%*"}, {"command_line": "say 100% ok"}, True),
    ({"CommandLine|contains": "a\\*b"}, {"command_line": "x a*b"}, True),
    ({"CommandLine|contains": "a\\*b"}, {"command_line": "x aXb"}, False),
    ({"Image": "C:\\Windows\\certutil.exe"}, {}, True),
    ({"DestinationPort|gte": 443}, {"dst_port": 8443}, True),
    ({"DestinationIp|cidr": "10.0.0.0/8"}, {"dst_ip": "10.2.3.4"}, True),
    ({"CommandLine": None}, {"command_line": ""}, True),
    ({"LogonType": 3}, {"fields": {"LogonType": "3"}}, True),
    ({"User|contains": "AUTHORI"}, {"fields": {"User": "NT AUTHORITY\\SYSTEM"}}, True),
    ({"Hashes|contains": "SHA256=" + "a" * 64}, {"file_hash": "a" * 64}, True),
])  # fmt: skip
def test_values_and_modifiers(
    selection: dict[str, Any], values: dict[str, Any], expected: bool
) -> None:
    found = detect(**selection)
    assert found.problems == []
    assert compile_query(found.rule.logic.query)(event(**values)) is expected


@pytest.mark.parametrize(("changes", "why"), [
    ({"detection": {"s": {"CommandLine|re": "a.*b"}, "condition": "s"}}, "modifier re"),
    ({"detection": {"s": {"CommandLine|base64offset|contains": "a"}, "condition": "s"}}, "base64"),
    ({"detection": {"s": {"CommandLine|contains": "a?b"}, "condition": "s"}}, "one character"),
    ({"detection": {"s": {"Image|cased|contains": "A"}, "condition": "s"}}, "cased"),
    ({"detection": {"s": {"a": "b"}, "condition": "s | count() > 5"}}, "counting"),
    ({"detection": {"s": {"a": "b"}, "timeframe": "5m", "condition": "s"}}, "timeframe"),
    ({"detection": {"s": {"a": "b"}, "condition": "s and t"}}, "unknown part t"),
    ({"detection": {"s": {"ParentImage|contains": "\\Temp\\"}, "condition": "s"}}, "parent"),
    ({"logsource": {"category": "raw_access_thread"}}, "log category"),
    ({"logsource": {"product": "macos"}}, "macos"),
    ({"correlation": {"type": "event_count"}}, "correlation"),
    ({"level": "extreme"}, "level"),
    ({"detection": None}, "without a detection"),
])  # fmt: skip
def test_what_is_not_supported_stays_out_with_a_reason(changes: dict[str, Any], why: str) -> None:
    found = convert(**changes)
    assert found.rule is None
    assert why in " ".join(found.problems)


def test_fields_that_are_only_guessed_are_named() -> None:
    found = detect(OriginalFileName="CertUtil.exe")
    assert found.needs == {"OriginalFileName": "fields.OriginalFileName"}
    assert any("OriginalFileName is read as" in w for w in found.warnings)


def test_several_rules_in_one_file_and_values_that_are_no_queries() -> None:
    text = "\n---\n".join(yaml.safe_dump({**DOWNLOAD, "id": str(i)}) for i in range(3))
    assert [c.source_id for c in read(text)] == ["0", "1", "2"]
    odd = detect(**{"CommandLine|contains": '" ) OR user:* ( "'})
    assert compile_query(odd.rule.logic.query)(event()) is False


@pytest.mark.parametrize("text", [
    "a: &a [x]\nb: *a", "- just\n- a list", "", "a: [", "!!python/object/apply:os.system ['id']",
    "x" * 300_000,
])  # fmt: skip
def test_files_that_are_not_read(text: str) -> None:
    with pytest.raises(BadRequestError):
        read(text)
