"""Working time, pauses and the state of each step."""

from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest

from app.siem.service_levels import (
    Calendar,
    ServiceLevels,
    Targets,
    counted_minutes,
    timers,
    working_minutes,
)

DHAKA = Calendar(timezone="Asia/Dhaka", days=[6, 0, 1, 2, 3])  # Sunday to Thursday, 9 to 17
BERLIN = Calendar(timezone="Europe/Berlin", start="00:00", end="06:00", days=[6])  # type: ignore[arg-type]


def at(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


@pytest.mark.parametrize(("start", "end", "calendar", "minutes"), [
    ("2026-12-29T04:00", "2026-12-29T05:30", DHAKA, 90),  # 10:00 to 11:30 there
    ("2026-12-29T10:00", "2026-12-30T04:00", DHAKA, 120),  # an hour before and after the night
    ("2026-12-31T10:00", "2027-01-03T04:00", DHAKA, 120),  # over the weekend, Friday and Saturday
    ("2027-01-01T04:00", "2027-01-02T10:00", DHAKA, 0),
    ("2026-03-28T20:00", "2026-03-29T20:00", BERLIN, 300),  # the night in which an hour is missing
    ("2026-10-24T20:00", "2026-10-25T20:00", BERLIN, 420),  # and the one that has it twice
])  # fmt: skip
def test_working_time(start: str, end: str, calendar: Calendar, minutes: int) -> None:
    assert working_minutes(at(start), at(end), calendar) == minutes


def test_holidays_do_not_count() -> None:
    closed = DHAKA.model_copy(update={"holidays": [date(2026, 12, 30)]})
    assert working_minutes(at("2026-12-29T10:00"), at("2026-12-31T04:00"), closed) == 120


def test_pauses_that_overlap_are_left_out_once() -> None:
    start = at("2026-12-29T04:00")

    def after(minutes: int) -> datetime:
        return start + timedelta(minutes=minutes)

    pauses = [(after(10), after(30)), (after(20), after(40)), (after(90), None)]
    assert counted_minutes(start, after(120), pauses, None) == 60
    assert counted_minutes(start, after(5), pauses, None) == 5
    assert counted_minutes(start, after(20), pauses, None) == 10


LEVELS = ServiceLevels(is_enabled=True, targets={"high": Targets(acknowledge=15, contain=60)})


def case(**values: Any) -> dict[str, Any]:
    return {"severity": "high", "created_at": at("2026-12-29T04:00"), "acknowledged_at": None,
            "triaged_at": None, "contained_at": None, "recovered_at": None, "closed_at": None,
            **values}  # fmt: skip


def states(now: str, *pauses: Any, **values: Any) -> dict[str, str]:
    return {t.step: t.state for t in timers(case(**values), list(pauses), LEVELS, at(now))}


def test_states() -> None:
    assert states("2026-12-29T04:10")["acknowledge"] == "running"
    assert states("2026-12-29T04:16")["acknowledge"] == "overdue"
    assert (
        states("2026-12-29T09:00", acknowledged_at=at("2026-12-29T04:05"))["acknowledge"] == "done"
    )
    assert (
        states("2026-12-29T09:00", acknowledged_at=at("2026-12-29T04:30"))["acknowledge"] == "late"
    )
    assert states("2026-12-29T09:00", (at("2026-12-29T04:05"), None))["contain"] == "paused"
    assert states("2026-12-29T04:10")["recover"] == "no_target"
    closed = states("2026-12-30T04:00", closed_at=at("2026-12-29T05:00"))
    assert (closed["contain"], closed["close"]) == ("missing", "done")


@pytest.mark.parametrize("values", [
    {"timezone": "Mars/Base"}, {"start": "18:00", "end": "09:00"}, {"days": []}, {"days": [7]},
])  # fmt: skip
def test_bad_calendars(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"zone|end after|working day"):
        Calendar(**values)
