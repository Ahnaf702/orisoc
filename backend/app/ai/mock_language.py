"""Periods and time steps in English questions, shared by the mock providers."""

import re
from dataclasses import dataclass

_NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "five": 5, "ten": 10}


@dataclass(frozen=True)
class Period:
    label: str
    start: str
    end: str = ""
    previous_start: str = ""


def read_period(text: str) -> tuple[Period | None, str]:
    match = re.search(
        r"\b(?:last|past|previous)\s+(\d{1,4}|one|two|three|five|ten)\s*"
        r"(minute|hour|day|week|month)s?\b",
        text,
    )
    if match:
        amount = _NUMBER_WORDS.get(match[1]) or int(match[1])
        unit = match[2]
        return (
            Period(
                f"the last {amount} {unit}{'s' if amount != 1 else ''}",
                f"now() - INTERVAL {amount} {unit.upper()}",
                previous_start=f"now() - INTERVAL {amount * 2} {unit.upper()}",
            ),
            text.replace(match[0], " "),
        )
    day = "toStartOfDay(now())"
    week, month = "toStartOfWeek(now(), 1)", "toStartOfMonth(now())"
    fixed = (
        (r"\btoday\b", Period("today", day, "", f"{day} - INTERVAL 1 DAY")),
        (r"\byesterday\b", Period("yesterday", f"{day} - INTERVAL 1 DAY", day,
                                  f"{day} - INTERVAL 2 DAY")),
        (r"\bthis week\b", Period("this week", week, "", f"{week} - INTERVAL 1 WEEK")),
        (r"\blast week\b", Period("last week", f"{week} - INTERVAL 1 WEEK", week,
                                  f"{week} - INTERVAL 2 WEEK")),
        (r"\bthis month\b", Period("this month", month, "", f"{month} - INTERVAL 1 MONTH")),
        (r"\blast month\b", Period("last month", f"{month} - INTERVAL 1 MONTH", month,
                                   f"{month} - INTERVAL 2 MONTH")),
        (r"\b(?:last|past) (?:24 hours|day)\b",
         Period("the last 24 hours", "now() - INTERVAL 24 HOUR", "",
                "now() - INTERVAL 48 HOUR")),
        (r"\b(?:last|past) hour\b",
         Period("the last hour", "now() - INTERVAL 1 HOUR", "", "now() - INTERVAL 2 HOUR")),
    )  # fmt: skip
    for pattern, period in fixed:
        if re.search(pattern, text):
            return period, re.sub(pattern, " ", text)
    return None, text


def read_grain(text: str) -> tuple[str, str]:
    for pattern, grain in (
        (r"\b(?:per|by|each|every) minute\b", "minute"),
        (r"\bhourly\b|\b(?:per|by|each|every) hour\b", "hour"),
        (r"\bdaily\b|\b(?:per|by|each|every) day\b", "day"),
        (r"\bweekly\b|\b(?:per|by|each|every) week\b", "week"),
        (r"\bmonthly\b|\b(?:per|by|each|every) month\b", "month"),
        (r"\bover time\b", "auto"),
    ):
        if re.search(pattern, text):
            return grain, re.sub(pattern, " ", text)
    return "", text


def when(period: Period) -> str:
    return f" in {period.label}" if period.label.startswith("the ") else f", {period.label}"


def grain_sql(grain: str, period: Period, column: str = "timestamp") -> tuple[str, str]:
    if grain == "auto":
        short = any(w in period.label for w in ("hour", "today", "yesterday", "minute"))
        grain = "hour" if short else "day"
    function = {
        "minute": "toStartOfMinute({})", "hour": "toStartOfHour({})", "day": "toDate({})",
        "week": "toStartOfWeek({}, 1)", "month": "toStartOfMonth({})",
    }[grain]  # fmt: skip
    return grain, function.format(column)
