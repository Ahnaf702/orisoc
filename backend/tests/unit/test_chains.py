"""Attack chains, state-based rules and what a rule needs, without a database."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest

from app.siem.alerts import Alert
from app.siem.chains import describe, group_alerts, is_chain, score_of, stages_of
from app.siem.detections import Absence, RuleInput, Threshold, required_fields
from app.siem.engine import Bucket, without
from app.siem.rulebook import build_events, evaluate

START = datetime(2026, 12, 25, 8, 0, tzinfo=UTC)


def alert(minutes: int, mitre: str, rule: str = "", **entities: Any) -> Alert:
    at = START + timedelta(minutes=minutes)
    values = {k: v if isinstance(v, list) else [v] for k, v in entities.items()}
    return Alert(id=uuid4(), rule_id=uuid4(), rule_name=rule or mitre, title=mitre, severity="high",
                 status="new", first_seen=at, last_seen=at, event_count=1, entities=values,
                 mitre=[mitre], created_at=at, updated_at=at, description="", group_key="",
                 **{k: v[0] for k, v in values.items() if k in ("user", "host", "src_ip", "dst_ip")})  # fmt: skip


def test_an_intrusion_across_computers_is_one_chain() -> None:
    story = [
        alert(0, "T1110.001", src_ip="203.0.113.9", host="web-01"),
        alert(10, "T1003.001", host="web-01", user="alice"),
        alert(30, "T1021.002", user="alice", host="srv-01"),
        alert(50, "T1486", host="srv-01"),
    ]
    other = [alert(5, "T1190", src_ip="198.51.100.7", host="shop"), alert(9, "T1190", host="shop")]
    groups = group_alerts([*story, *other])
    assert sorted(len(g.alerts) for g in groups) == [2, 4]
    group = next(g for g in groups if len(g.alerts) == 4)
    stages = stages_of(group.alerts)
    assert [s.tactic for s in stages] == ["credential-access", "lateral-movement", "impact"]
    assert is_chain(group, stages)
    assert score_of(group.alerts, stages) > 60
    title, entities = describe(group, stages)
    assert title == "Credential access to impact around computer web-01"
    assert entities["user"] == ["alice"]
    pair = next(g for g in groups if len(g.alerts) == 2)
    assert not is_chain(pair, stages_of(pair.alerts))


def test_what_does_not_connect_alerts() -> None:
    far = [alert(0, "T1110", user="alice"), alert(60 * 30, "T1486", user="alice")]
    assert group_alerts(far) == [], "more than a day apart"
    shared = [alert(i, "T1110", user="SYSTEM", host=f"h{i}") for i in range(5)]
    assert group_alerts(shared) == [], "every computer has this account"
    scan = [
        alert(0, "T1046", dst_ip=[f"10.0.0.{i}" for i in range(20)]),
        alert(1, "T1486", dst_ip="10.0.0.3"),
    ]
    assert group_alerts(scan) == [], "a scan names everything"
    busy = [alert(i, "T1110", src_ip="10.0.0.1", host=f"h{i}") for i in range(30)]
    assert group_alerts(busy) == [], "a value in nearly every alert, such as a proxy"


def test_a_technique_with_several_tactics_takes_the_one_that_fits() -> None:
    # T1078 belongs to initial access, persistence, privilege escalation and defense evasion.
    early = stages_of([alert(0, "T1078"), alert(5, "T1486")])
    assert early[0].tactic == "initial-access"
    late = stages_of([alert(0, "T1053.005"), alert(5, "T1078")])
    assert late[-1].tactic != "initial-access"


# --- state-based rules -----------------------------------------------------------------------


def bucket(minute: float) -> Bucket:
    at = START + timedelta(minutes=minute)
    return Bucket(at, at, 1)


@pytest.mark.parametrize(
    ("expected", "direction", "until", "found"),
    [
        ([], "after", 60, 1), ([5], "after", 60, 0), ([31], "after", 60, 1), ([-5], "after", 60, 1),
        ([], "after", 20, 0),  # the window is still open
        ([-5], "before", 60, 0), ([5], "before", 60, 1), ([-31], "before", 60, 1),
    ],
)  # fmt: skip
def test_without(expected: list[int], direction: str, until: int, found: int) -> None:
    result = without(
        [bucket(0)], [bucket(m) for m in expected], direction=direction,
        window=timedelta(minutes=30), until=START + timedelta(minutes=until),
    )  # fmt: skip
    assert len(result) == found


def test_absence_rule_in_memory() -> None:
    rule = RuleInput.model_validate({
        "name": "Log cleared without maintenance", "severity": "high",
        "logic": {"type": "absence", "query": "action:log_cleared", "by": "host", "direction": "before",
                  "expected": "event_code:maintenance_started", "window_minutes": 60},
    })  # fmt: skip
    cleared = {"action": "log_cleared", "host": "srv-01"}
    planned = {"event_code": "maintenance_started", "host": "srv-01"}
    assert evaluate(rule, build_events([cleared]))
    assert not evaluate(rule, build_events([planned, {**cleared, "after": 600}]))
    assert evaluate(rule, build_events([{**planned, "host": "srv-02"}, {**cleared, "after": 600}]))


def test_required_fields() -> None:
    threshold = Threshold(type="threshold", query='action:logon -user:x "text" dst_port>5', threshold=1,
                          group_by=["src_ip"])  # fmt: skip
    assert required_fields(threshold) == ["action", "raw", "dst_port", "src_ip"]
    absence = Absence(type="absence", query="action:logon", by="user", expected="action:logoff",
                      expected_by="target_user")  # fmt: skip
    assert required_fields(absence) == ["action", "user", "target_user"]
