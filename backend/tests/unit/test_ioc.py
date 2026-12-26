"""Indicators in text, block lists with networks, and lines without a parser."""

from datetime import UTC, datetime
from uuid import UUID

import pytest

from app.siem.intel import classify_network, values_in_pattern
from app.siem.ioc import describe, extract
from app.siem.pipeline import Incoming, Indicator, Pipeline, Source
from app.siem.schema import COLUMNS

HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def test_a_report_with_defanged_values() -> None:
    text = f"""The loader (invoice.exe, {HASH.upper()}) asked hxxps://cdn.bad[.]example/a.php?id=1, then
    connected to 203.0.113[.]77 and 2001:db8::7. Contact: soc[at]corp.example. See CVE-2026-12345.
    Version 1.2.3.4.5 and 10.0.0.5 are not interesting."""
    found = describe(text)
    assert found["url"] == ["https://cdn.bad.example/a.php?id=1"]
    assert found["ip"] == ["203.0.113.77", "10.0.0.5", "2001:db8::7"]
    assert found["hash"] == [HASH]
    assert "cdn.bad.example" in found["domain"]
    assert "invoice.exe" not in found["domain"]
    assert (found["email"], found["cve"]) == (["soc@corp.example"], ["CVE-2026-12345"])


def test_private_addresses_are_not_indicators() -> None:
    assert extract("from 10.0.0.5 to 203.0.113.9 at 2026-12-25 10:15:00.123") == [
        ("ip", "203.0.113.9")
    ]


@pytest.mark.parametrize(
    ("value", "network"),
    [("203.0.113.0/24", "203.0.113.0/24"), ("203.0.113.9/32", "203.0.113.9"),
     ("203.0.113.9/24", "203.0.113.0/24"), ("0.0.0.0/0", None), ("text", None),
     ("2001:db8::/32", "2001:db8::/32")],
)  # fmt: skip
def test_networks(value: str, network: str | None) -> None:
    assert (found := classify_network(value)) == (("ip", network) if network else None), found


def _row(line: str, parser: str = "auto") -> dict[str, object]:
    pipeline = Pipeline("t")
    pipeline.indicators = {
        ("ip", "203.0.113.0/24"): Indicator("203.0.113.0/24", "DROP", 90),
        ("ip", "203.0.113.9"): Indicator("203.0.113.9", "Feodo", 95),
        ("ip", "2001:db8::/32"): Indicator("2001:db8::/32", "DROP", 60),
        ("domain", "bad.example"): Indicator("bad.example", "MISP", 80),
    }
    item = Incoming(line, datetime(2026, 12, 25, 12, tzinfo=UTC), "", Source("x", parser))
    return dict(zip(COLUMNS, pipeline.process([item], UUID(int=0)).rows[0], strict=True))


def test_addresses_match_networks_and_the_highest_score_wins() -> None:
    line = '{{"src_ip": "{}", "message": "x"}}'
    assert _row(line.format("203.0.113.5"))["threat_indicator"] == "203.0.113.0/24"
    assert _row(line.format("203.0.113.9"))["threat_source"] == "Feodo"
    assert _row(line.format("2001:db8:1::5"))["threat_score"] == 60
    assert _row(line.format("198.51.100.5"))["threat_indicator"] == ""


def test_lines_without_a_parser_are_searched_for_indicators() -> None:
    row = _row("<30>Dec 25 10:15:00 app01 weird[1]: talked to 203.0.113.9 and more")
    assert (row["parse_status"], row["threat_indicator"]) == ("partial", "203.0.113.9")
    assert _row("nothing here")["threat_indicator"] == ""


def test_stix_patterns_with_networks() -> None:
    pattern = "[ipv4-addr:value = '203.0.113.0/24'] OR [domain-name:value = 'bad.example']"
    assert values_in_pattern(pattern) == [("ip", "203.0.113.0/24"), ("domain", "bad.example")]
