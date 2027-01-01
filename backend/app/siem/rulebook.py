"""The rule library: files in rules/, their checks and tests, and the ATT&CK coverage.

Usage: python -m app.siem.rulebook            check and test every rule
       python -m app.siem.rulebook coverage   techniques per tactic

Tests run in memory, so they need no database. The same tests also run against ClickHouse in the
integration tests, which shows that both ways of evaluating a rule agree.
"""

import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import REPO_ROOT
from app.siem.detections import Absence, FirstSeen, RuleInput, Threshold
from app.siem.engine import Bucket, match_sequence, sliding_threshold, without
from app.siem.matcher import Event, compile_query
from app.siem.parsers import REGISTRY
from app.siem.profiles import PROFILES
from app.siem.schema import FIELDS

RULES_DIR = REPO_ROOT / "rules"
TEST_NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
MAX_TEST_EVENTS = 20_000


class Tests(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fires: list[list[dict[str, Any]]] = Field(min_length=1)
    quiet: list[list[dict[str, Any]]] = Field(min_length=1)


class LibraryRule(RuleInput):
    """A rule as it stands in a file. All descriptions are required here."""

    code: str = Field(pattern=r"^ORI-[A-Z]{4}-\d{3}$")
    category: str
    false_positives: str = Field(min_length=5, max_length=2000)
    investigation: str = Field(min_length=5, max_length=2000)
    sources: list[str] = Field(min_length=1)
    tests: Tests


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]


@lru_cache
def techniques() -> dict[str, Technique]:
    content = yaml.safe_load((RULES_DIR / "mitre_attack" / "techniques.yml").read_text())
    return {
        key: Technique(key, value["name"], tuple(value["tactics"]))
        for key, value in content["techniques"].items()
    }


@lru_cache
def tactics() -> dict[str, str]:
    content = yaml.safe_load((RULES_DIR / "mitre_attack" / "techniques.yml").read_text())
    return dict(content["tactics"])


@lru_cache
def load(directory: Path = RULES_DIR) -> tuple[LibraryRule, ...]:
    """Every rule of the library. Raises ValueError with the file and the rule that is wrong."""
    rules: list[LibraryRule] = []
    for path in sorted(directory.glob("*.yml")):
        content = yaml.safe_load(path.read_text(encoding="utf-8"))
        defaults = content.get("defaults", {})
        for entry in content["rules"]:
            try:
                rules.append(_read(dict(entry), defaults, path.stem))
            except (ValueError, KeyError) as exc:
                raise ValueError(f"{path.name}, {entry.get('id', '?')}: {exc}") from exc
    for name in ("code", "name"):
        values = [getattr(r, name) for r in rules]
        if len(values) != len(set(values)):
            double = next(v for v in values if values.count(v) > 1)
            raise ValueError(f"{name} {double} is used twice")
    return tuple(rules)


def _read(entry: dict[str, Any], defaults: dict[str, Any], category: str) -> LibraryRule:
    logic = {"type": "threshold", **entry.pop("logic")}
    if logic["type"] == "threshold":
        logic = {"threshold": 1, "group_by": [], **logic}
    tests = {
        kind: [
            [_with_defaults(defaults.get("event", {}), event) for event in case] for case in cases
        ]
        for kind, cases in entry.pop("tests").items()
    }
    rule = LibraryRule(
        code=entry.pop("id"), category=category, logic=logic, tests=tests,
        **{"sources": defaults.get("sources", []), **entry},
    )  # fmt: skip
    if unknown := [m for m in rule.mitre if m not in techniques()]:
        raise ValueError(f"{unknown[0]} is missing in mitre_attack/techniques.yml")
    if not rule.mitre:
        raise ValueError("a rule needs an ATT&CK technique")
    if unknown := [s for s in rule.sources if s not in REGISTRY and s not in PROFILES]:
        raise ValueError(f"{unknown[0]} is not a source type")
    return rule


def _with_defaults(common: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
    merged = {**common, **event}
    if "fields" in common and "fields" in event:
        merged["fields"] = {**common["fields"], **event["fields"]}
    return merged


# --- tests -----------------------------------------------------------------------------------


def build_events(
    case: Iterable[Mapping[str, Any]], now: datetime = TEST_NOW
) -> list[dict[str, Any]]:
    """Events of a test, the last of them a moment before now.

    after      seconds since the event before
    repeat     how many times, every so many seconds
    vary       the field that gets another value each time
    days_ago   for rules that compare with the past
    """
    planned: list[tuple[float, dict[str, Any]]] = []
    clock = 0.0
    for step in case:
        event = dict(step)
        after, repeat = float(event.pop("after", 0)), int(event.pop("repeat", 1))
        every, vary = float(event.pop("every", 1)), event.pop("vary", None)
        days = float(event.pop("days_ago", 0))
        if unknown := [
            k for k in event if k not in FIELDS and k not in ("raw", "fields", "_lists")
        ]:
            raise ValueError(f"{unknown[0]} is not a field")
        if repeat > MAX_TEST_EVENTS:
            raise ValueError(f"a test may have {MAX_TEST_EVENTS} events")
        clock += after
        for index in range(repeat):
            copy = dict(event)
            if vary and vary.startswith("fields."):
                inner = vary.removeprefix("fields.")
                copy["fields"] = {**copy.get("fields", {}),
                                  inner: f"{copy.get('fields', {}).get(inner, 'v')}-{index}"}  # fmt: skip
            elif vary:
                copy[vary] = _another(vary, event.get(vary), index)
            planned.append((clock + index * every - days * 86_400, copy))
        clock += (repeat - 1) * every
    end = max((at for at, _ in planned), default=0)
    return [{**event, "timestamp": now - timedelta(seconds=30 + end - at)} for at, event in planned]


def _another(name: str, value: Any, index: int) -> Any:
    kind = FIELDS[name].type
    if kind == "ip":
        base = "10.7" if str(value or "10.").startswith("10.") else "198.51"
        return f"{base}.{index // 250}.{index % 250 + 1}"
    if kind == "number":
        return index + 1
    if name == "domain":
        return f"x{index}.a.b.example"
    return f"{value or 'v'}-{index}"


def _read_field(event: Mapping[str, Any], name: str) -> str:
    if name.startswith("fields."):
        return str((event.get("fields") or {}).get(name.removeprefix("fields."), ""))
    return str(event.get(name) or "")


def evaluate(rule: RuleInput, events: list[dict[str, Any]], now: datetime = TEST_NOW) -> bool:
    """Whether the rule would raise an alert for these events."""
    logic = rule.logic
    ordered = sorted(events, key=lambda e: e["timestamp"])
    if isinstance(logic, Threshold):
        matches = compile_query(logic.query)
        window = timedelta(minutes=logic.window_minutes)
        groups: dict[tuple[str, ...], list[Bucket]] = {}
        for event in ordered:
            key = tuple(_read_field(event, g) for g in logic.group_by)
            if not matches(event) or any(k in ("", "0") for k in key):
                continue
            value = _read_field(event, logic.field) if logic.metric == "distinct" else ""
            amount = (
                int(float(_read_field(event, logic.field) or 0)) if logic.metric == "sum" else 0
            )
            groups.setdefault(key, []).append(
                Bucket(event["timestamp"], event["timestamp"], 1, amount,
                       frozenset({value} - {"", "0"}))
            )  # fmt: skip
        return any(
            sliding_threshold(b, metric=logic.metric, threshold=logic.threshold, window=window)
            for b in groups.values()
        )
    if isinstance(logic, FirstSeen):
        return _first_seen(logic, ordered, now)
    if isinstance(logic, Absence):
        return _absence(logic, ordered, now)
    steps = [(compile_query(s.query), s.by, s.count) for s in logic.steps]
    values: dict[str, list[list[Bucket]]] = {}
    for event in ordered:
        for index, (test, by, _) in enumerate(steps):
            value = _read_field(event, by)
            if value not in ("", "0") and test(event):
                found = values.setdefault(value, [[] for _ in steps])
                found[index].append(Bucket(event["timestamp"], event["timestamp"], 1))
    window = timedelta(minutes=logic.window_minutes)
    return any(
        all(buckets) and match_sequence(buckets, [count for _, _, count in steps], window)
        for buckets in values.values()
    )


def _first_seen(logic: FirstSeen, events: list[dict[str, Any]], now: datetime) -> bool:
    matches: Callable[[Event], bool] = compile_query(logic.query)
    today = now - timedelta(days=1)
    known: set[tuple[str, str]] = set()
    groups: set[str] = set()
    for event in events:
        value = _read_field(event, logic.field)
        group = _read_field(event, logic.group_by) if logic.group_by else ""
        if not value or not matches(event) or (logic.group_by and not group):
            continue
        if event["timestamp"] < today:
            known.add((group, value))
            groups.add(group)
        elif group in groups and (group, value) not in known:
            return True
    return False


def _absence(logic: Absence, events: list[dict[str, Any]], now: datetime) -> bool:
    seen, came = compile_query(logic.query), compile_query(logic.expected)
    groups: dict[str, tuple[list[Bucket], list[Bucket]]] = {}
    for event in events:
        moment = Bucket(event["timestamp"], event["timestamp"], 1)
        for index, (test, by) in enumerate(((seen, logic.by),
                                            (came, logic.expected_by or logic.by))):  # fmt: skip
            if test(event) and (value := _read_field(event, by)) not in ("", "0"):
                groups.setdefault(value, ([], []))[index].append(moment)
    window = timedelta(minutes=logic.window_minutes)
    return any(
        without(a, b, direction=logic.direction, window=window, until=now)
        for a, b in groups.values()
    )


def check(rule: LibraryRule) -> list[str]:
    """What is wrong with a rule. An empty list means that all its tests pass."""
    problems = []
    expected: tuple[tuple[Literal["fires", "quiet"], bool], ...] = (
        ("fires", True),
        ("quiet", False),
    )
    for kind, wanted in expected:
        for number, case in enumerate(getattr(rule.tests, kind), start=1):
            if evaluate(rule, build_events(case)) is not wanted:
                problems.append(f"{rule.code} {rule.name}: test {kind} {number} failed")
    return problems


def coverage(rules: Iterable[RuleInput]) -> dict[str, list[dict[str, Any]]]:
    """Per tactic, the techniques and how many of these rules look for each."""
    counts: dict[str, int] = {}
    for rule in rules:
        for technique in rule.mitre:
            counts[technique] = counts.get(technique, 0) + 1
    result: dict[str, list[dict[str, Any]]] = {tactic: [] for tactic in tactics()}
    for item in techniques().values():
        for tactic in item.tactics:
            result[tactic].append({"id": item.id, "name": item.name,
                                   "rules": counts.get(item.id, 0)})  # fmt: skip
    return result


def main(argv: list[str]) -> int:
    try:
        rules = load()
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    if argv == ["coverage"]:
        for tactic, items in coverage(rules).items():
            covered = [i["id"] for i in items if i["rules"]]
            print(f"{tactics()[tactic]:22} {len(covered):3}  {', '.join(covered)}")
        return 0
    problems = [p for rule in rules for p in check(rule)]
    for problem in problems:
        print(problem, file=sys.stderr)
    cases = sum(len(r.tests.fires) + len(r.tests.quiet) for r in rules)
    print(f"{len(rules)} rules, {cases} tests, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
