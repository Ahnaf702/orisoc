"""Local, deterministic explanations. Result values never leave the application here."""

import math
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel

# Numbers that are names: adding them up means nothing.
_CODES = ("status_code", "http_status", "dst_port", "src_port")

ChartKind = Literal["value", "line", "bar", "table"]
_ADDITIVE = (
    "count",
    "megabytes",
    "revenue",
    "orders",
    "events",
    "refunds",
    "errors",
    "signups",
    "requests",
)
_NOT_ADDITIVE = ("average", "avg", "rate", "percent", "latency", "_ms", "user", "session", "uniq",
                 "p95", "p50", "median", "share")  # fmt: skip


class ChartHint(BaseModel):
    kind: ChartKind
    x: str = ""
    y: list[str] = []
    group: str = ""


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float | Decimal) and not isinstance(value, bool)


def format_value(column: str, value: Any) -> str:
    if column in _CODES:
        return str(value)
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        return "no value"
    if isinstance(value, datetime):
        return value.strftime("%-d %b %Y, %H:%M")
    if isinstance(value, date):
        return value.strftime("%-d %b %Y")
    if not _is_number(value):
        return str(value)[:80] or "(not set)"
    name = column.lower()
    if "revenue" in name:
        sign = "-" if value < 0 else ""
        return f"{sign}${abs(value):,.2f}"
    text = f"{value:,.2f}".rstrip("0").rstrip(".") if float(value) % 1 else f"{int(value):,}"
    if "percent" in name or name.endswith("rate"):
        return f"{text}%"
    return f"{text} ms" if name.endswith("_ms") else text


def label(column: str) -> str:
    if column.endswith("_count"):
        noun = column.removesuffix("_count").replace("_", " ")
        return noun + ("es" if noun.endswith(("ch", "sh", "s", "x")) else "s")
    return column.removesuffix("_percent").removesuffix("_ms").replace("_", " ")


def _adds_up(column: str) -> bool:
    name = column.lower()
    return any(w in name for w in _ADDITIVE) and not any(w in name for w in _NOT_ADDITIVE)


def _split(columns: list[str], types: list[str]) -> tuple[list[int], list[int], list[int]]:
    time, text, numbers = [], [], []
    for i, kind in enumerate(types):
        base = kind.replace("Nullable(", "").replace("LowCardinality(", "")
        if base.startswith(("Date", "DateTime")):
            time.append(i)
        elif base.startswith(("UInt", "Int", "Float", "Decimal")) and columns[i] not in _CODES:
            numbers.append(i)
        else:
            text.append(i)
    return time, text, numbers


def chart_hint(
    columns: list[str], types: list[str], rows: list[list[Any]], *, aggregate_only: bool
) -> ChartHint:
    time, text, numbers = _split(columns, types)
    if not rows or not numbers or not aggregate_only:
        return ChartHint(kind="table")
    y = [columns[i] for i in numbers]
    if len(rows) == 1:
        return ChartHint(kind="value", y=y)
    if len(time) == 1 and len(text) <= 1:
        return ChartHint(kind="line", x=columns[time[0]], y=y,
                         group=columns[text[0]] if text else "")  # fmt: skip
    if len(text) == 1 and not time and len(rows) <= 50:
        return ChartHint(kind="bar", x=columns[text[0]], y=y)
    return ChartHint(kind="table")


def explain(
    columns: list[str], types: list[str], rows: list[list[Any]], *, aggregate_only: bool = True
) -> str:
    if not rows:
        return "No events match this question. Try a longer period or fewer filters."
    time, text, numbers = _split(columns, types)
    if not aggregate_only or not numbers:
        return f"The table lists {len(rows):,} matching row{'s' if len(rows) != 1 else ''}."
    if len(rows) == 1 and not text and not time:
        parts = [f"{label(columns[i])}: {format_value(columns[i], rows[0][i])}" for i in numbers]
        return _sentence("; ".join(parts))
    main = numbers[0]
    known = [r for r in rows if r[main] is not None and math.isfinite(float(r[main]))]
    if not known:
        return "The query ran, but there is no value to report for this period."
    name = columns[main]
    top = max(known, key=lambda r: r[main])
    low = min(known, key=lambda r: r[main])
    if time and not text:
        return _explain_series(name, main, time[0], known, top, low)
    if len(text) == 1 and columns[text[0]] == "period" and len(known) == 2:
        return _explain_change(name, main, text[0], known)
    ranking = _explain_ranking(name, main, text or time, known, top, low, columns)
    if time and text:
        ranking += (
            f" Those values are from {format_value('', top[time[0]])} and"
            f" {format_value('', low[time[0]])}."
        )
    return ranking


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:] + "."


def _explain_series(
    name: str, main: int, time: int, rows: list[list[Any]], top: list[Any], low: list[Any]
) -> str:
    peak = format_value(name, top[main])
    text = (
        f"{label(name)} peaked at {peak} on {format_value('', top[time])}, "
        f"with a low of {format_value(name, low[main])} on {format_value('', low[time])}"
    )
    if _adds_up(name):
        text += f". The total is {format_value(name, sum(r[main] for r in rows))}"
    return _sentence(text) + " The first and last points can cover partial periods."


def _explain_change(name: str, main: int, period: int, rows: list[list[Any]]) -> str:
    values = {r[period]: r[main] for r in rows}
    current, previous = values.get("current"), values.get("previous")
    if current is None or previous is None:
        return "There is no earlier period to compare with."
    text = (f"{label(name)}: {format_value(name, current)}, against "
            f"{format_value(name, previous)} in the period before")  # fmt: skip
    if previous:
        change = 100 * (float(current) - float(previous)) / abs(float(previous))
        text += f", a change of {change:+.1f}%"
    return _sentence(text)


def _explain_ranking(
    name: str, main: int, groups: list[int], rows: list[list[Any]], top: list[Any],
    low: list[Any], columns: list[str],
) -> str:  # fmt: skip
    def who(row: list[Any]) -> str:
        return ", ".join(format_value(columns[g], row[g]) for g in groups)

    if len(rows) == 1:
        return f"Only {who(top)} matches, with {format_value(name, top[main])} {label(name)}."
    most, least = ("most", "fewest") if name.endswith("_count") else ("highest", "lowest")
    text = f"{who(top)} has the {most} {label(name)}, {format_value(name, top[main])}"
    total = sum(r[main] for r in rows)
    if _adds_up(name) and total > 0 and low[main] >= 0:
        share = 100 * float(top[main]) / float(total)
        text += f", which is {share:.0f}% of the total of these {len(rows)} rows"
    text += f". {who(low)} has the {least}, {format_value(name, low[main])}"
    return text + "."
