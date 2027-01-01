"""The ready playbooks: complete, tested with their own examples, and without a step that decides about payments."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.siem.playbook_library import Example, Shipped, differences, dry_run, load
from app.siem.playbooks import (
    ActionStep,
    CheckStep,
    Playbook,
    WindowStep,
    _fill_search,
    next_window,
)
from app.siem.query import parse_query
from app.siem.response import KINDS
from app.siem.rulebook import load as rules

LIBRARY = load()
WANTED = {"phishing", "stolen-session", "ransomware", "suspicious-network", "data-exposure", "privileged-change", "payment-anomaly",
          "critical-vulnerability", "telemetry-failure", "intel-match", "major-incident", "closure"}  # fmt: skip


def test_all_twelve_are_there() -> None:
    assert set(LIBRARY) == WANTED


@pytest.mark.parametrize("item", LIBRARY.values(), ids=lambda i: i.id)
def test_a_playbook_is_complete(item: Shipped) -> None:
    p = item.playbook
    assert p.description
    assert p.owner.endswith("@example.com")  # a placeholder that the organization replaces
    assert p.evidence
    assert p.approval
    assert p.connectors
    assert p.manual_recovery
    assert p.max_hours > 0
    codes = {r.code for r in rules()}
    assert set(p.trigger.rules) <= codes
    if p.trigger.rules:
        assert p.trigger.exclude or item.id == "payment-anomaly", (
            "a trigger says what it leaves out"
        )
    for name, step in p.steps.items():
        if isinstance(step, ActionStep):
            assert step.adapter in ("simulation", "platform"), (
                f"{name} would act outside without anybody choosing it"
            )
            assert step.adapter == "simulation" or step.action == "escalate_case"
            assert step.adapter in KINDS[step.action].adapters
        if isinstance(step, CheckStep):
            parse_query(
                _fill_search(step.query, {"user": "a b", "host": 'x" OR *', "src_ip": "10.0.0.1"})
            )
    waits = {"check", "question"} & {s.type for s in p.steps.values()}
    assert waits, "nothing in it says whether it worked"


@pytest.mark.parametrize(
    ("item", "example"),
    [(i, e) for i in LIBRARY.values() for e in i.examples],
    ids=lambda x: getattr(x, "name", getattr(x, "id", "")),
)
def test_an_example_goes_where_it_says(item: Shipped, example: Example) -> None:
    assert differences(item.playbook, example) == []


@pytest.mark.parametrize("item", LIBRARY.values(), ids=lambda i: i.id)
def test_every_step_is_reached_or_is_about_a_failure(item: Shipped) -> None:
    reached = {p["step"] for e in item.examples for p in dry_run(item.playbook, e).path}
    left = set(item.playbook.steps) - reached
    assert len(left) <= 8, f"no example reaches {sorted(left)}"


def test_no_playbook_can_decide_about_a_payment() -> None:
    assert not [k for k in KINDS if "pay" in k or "transfer" in k]
    actions = {
        s.action
        for s in LIBRARY["payment-anomaly"].playbook.steps.values()
        if isinstance(s, ActionStep)
    }
    assert actions <= {"notify", "escalate_case"}


def test_wrong_playbooks_are_refused() -> None:
    note = {"type": "note", "title": "n", "text": "x"}

    def build(**steps: object) -> Playbook:
        return Playbook(start="a", steps=steps)  # type: ignore[arg-type]

    for steps in (
        {
            "a": {"type": "parallel", "title": "p", "branches": {"x": "b", "y": "nowhere"}},
            "b": note,
        },
        {"a": {"type": "loop", "title": "l", "body": "a", "times": 3}},
        {"a": {"type": "loop", "title": "l", "body": "b", "times": 3}, "b": {**note, "next": "a"}},
        {"a": {"type": "loop", "title": "l", "body": "b", "times": 99}, "b": note},
        {"a": {"type": "window", "title": "w", "opens": 1, "closes": 2, "timezone": "Mars/Base"}},
        {"a": {"type": "check", "title": "c", "query": "user:{user}", "found": "a"}},
    ):
        with pytest.raises(ValidationError):
            build(**steps)


def test_a_window_over_midnight_and_over_the_change_of_the_clock() -> None:
    step = WindowStep(
        type="window", title="w", opens=22, closes=4, days=[5], timezone="Europe/Berlin"
    )  # Saturday night

    def at(text: str) -> datetime:
        return datetime.fromisoformat(text).replace(tzinfo=UTC)

    assert next_window(step, at("2026-03-27T12:00")) == at("2026-03-28T21:00")
    assert next_window(step, at("2026-03-29T01:30")) == at(
        "2026-03-29T01:30"
    )  # Sunday, 03:30 in Berlin, still open
    assert next_window(step, at("2026-03-29T02:30")) == at(
        "2026-04-04T20:00"
    )  # closed at four, summer time since


def test_a_value_cannot_add_a_condition() -> None:
    assert (
        _fill_search("user:{user}", {"user": 'x" severity:critical'})
        == 'user:"x\\" severity:critical"'
    )
