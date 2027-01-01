"""Notices when a log source still sends, but no longer what the rules need.

For each source and kind of log, the share of events that fill a field is compared with the days
before. A source can also become silent, send much less or more, or send lines that no parser
understands. Each problem is told once, and once more when it is over.
"""

import json
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from functools import partial
from typing import Any, Literal

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.postgres import Postgres
from app.siem.delivery import DeliveryService
from app.siem.detections import Rule, RuleService, required_fields
from app.siem.pipeline import CHECK_TYPE
from app.siem.sources import SourceService

FIELDS = ("user", "target_user", "host", "src_ip", "dst_ip", "dst_port", "process",
          "command_line", "file_hash", "domain", "url", "action", "outcome", "category",
          "rule_name")  # fmt: skip
_EMPTY = {"action": "'other'", "outcome": "'unknown'", "dst_port": "0"}
DAYS = 7
WINDOW = timedelta(hours=1)
MIN_NOW = 30  # events in the last hour, before anything is said about fields
MIN_BEFORE = 200  # events in the days before
USUAL = 0.5  # a field that fewer events fill is optional
LOST = 0.5  # of its usual share
BACK = 0.8
VOLUME_PER_HOUR = 50


class Problem(BaseModel):
    source_name: str
    source_type: str
    kind: Literal["field", "unparsed", "volume", "silent", "mandatory"]
    subject: str = ""
    details: dict[str, Any] = {}
    since: datetime | None = None
    resolved_at: datetime | None = None

    @property
    def key(self) -> tuple[str, str, str, str]:
        return self.source_name, self.source_type, self.kind, self.subject

    @property
    def text(self) -> str:
        d = self.details
        if self.kind == "mandatory":
            return f"{self.subject} is filled in {d['now']:.0%} of the payments of an hour."
        if self.kind == "field":
            return (f"{self.subject} is filled in {d['now']:.0%} of the events of "
                    f"{self.source_type}, before in {d['usual']:.0%}.")  # fmt: skip
        if self.kind == "unparsed":
            return f"{d['now']:.0%} of the lines are not understood, before {d['usual']:.0%}."
        if self.kind == "volume":
            return f"{d['now']:,} events in an hour, usually {d['usual']:,}."
        return f"Nothing has arrived since {d['last']}."


class Counts(BaseModel):
    events: int
    unparsed: int
    filled: dict[str, int]


class QualityService:
    def __init__(self, pg: Postgres, db: Database, delivery: DeliveryService) -> None:
        self.pg, self.db, self.delivery = pg, db, delivery
        self.rules = RuleService(db)

    # --- counting ----------------------------------------------------------------------------

    def _count(self, start: datetime, end: datetime) -> dict[tuple[str, str], Counts]:
        filled = ", ".join(f"countIf(e.{f} != {_EMPTY.get(f, chr(39) * 2)}) AS f_{f}"
                           for f in FIELDS)  # fmt: skip
        rows = self.db.query(
            "SELECT e.source_name AS name, e.source_type AS type, count() AS events, "
            f"countIf(e.parse_status = 'failed') AS unparsed, {filled} "
            f"FROM {self.db.analytics}.security_events AS e "
            "WHERE e.received_at >= {a:DateTime64(3, 'UTC')} "
            "AND e.received_at < {b:DateTime64(3, 'UTC')} "
            "AND e.source_type != {c:String} GROUP BY name, type LIMIT 5000",
            {"a": start, "b": end, "c": CHECK_TYPE},
        ).dicts()
        return {
            (r["name"], r["type"]): Counts(
                events=r["events"], unparsed=r["unparsed"], filled={f: r[f"f_{f}"] for f in FIELDS}
            )
            for r in rows
        }

    def _keep_days(self, today: date) -> None:
        """Counts each finished day once."""
        known = {
            r["day"]
            for r in self.pg.all("SELECT DISTINCT day FROM source_quality WHERE part = 'day'")
        }
        for back in range(1, DAYS + 1):
            day = today - timedelta(days=back)
            if day in known:
                continue
            start = datetime(day.year, day.month, day.day, tzinfo=UTC)
            found = self._count(start, start + timedelta(days=1))
            for (name, kind), c in found.items():
                self.pg.run(
                    "INSERT INTO source_quality (source_name, source_type, day, events, unparsed, "
                    "filled) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                    [name, kind, day, c.events, c.unparsed, json.dumps(c.filled)],
                )
            if not found:  # remember also a day without events, so nobody counts it again
                self.pg.run("INSERT INTO source_quality (source_name, source_type, day, events, "
                            "unparsed, filled) VALUES ('', '', %s, 0, 0, '{}') "
                            "ON CONFLICT DO NOTHING", [day])  # fmt: skip
        self.pg.run("DELETE FROM source_quality WHERE day < %s", [today - timedelta(days=30)])

    def _keep_hour(self, today: date, current: dict[tuple[str, str], Counts]) -> None:
        for (name, kind), c in current.items():
            self.pg.run(
                "INSERT INTO source_quality (source_name, source_type, day, part, events, "
                "unparsed, filled) VALUES (%s, %s, %s, 'hour', %s, %s, %s) "
                "ON CONFLICT (tenant, source_name, source_type, day, part) DO UPDATE SET "
                "events = excluded.events, unparsed = excluded.unparsed, filled = excluded.filled",
                [name, kind, today, c.events, c.unparsed, json.dumps(c.filled)],
            )

    def shares(self) -> dict[str, dict[str, float]]:
        """For each kind of log, how many of its events fill each field, from the newest count."""
        rows = self.pg.all(
            "SELECT DISTINCT ON (source_name, source_type) source_type, events, filled "
            "FROM source_quality WHERE source_name <> '' AND events > 0 "
            "AND day >= current_date - 7 ORDER BY source_name, source_type, day DESC, part DESC"
        )
        found: dict[str, dict[str, float]] = {}
        for r in rows:  # the best source of a kind counts: one that works is enough for a rule
            mine = found.setdefault(r["source_type"], {})
            for name, number in r["filled"].items():
                mine[name] = max(mine.get(name, 0), number / r["events"])
        return found

    def _before(self, today: date) -> dict[tuple[str, str], tuple[Counts, int]]:
        rows = self.pg.all(
            "SELECT source_name, source_type, events, unparsed, filled FROM source_quality "
            "WHERE part = 'day' AND day >= %s AND source_name <> ''",
            [today - timedelta(days=DAYS)],
        )  # fmt: skip
        found: dict[tuple[str, str], tuple[Counts, int]] = {}
        for r in rows:
            key = (r["source_name"], r["source_type"])
            total, days = found.get(key, (Counts(events=0, unparsed=0, filled={}), 0))
            total.events += r["events"]
            total.unparsed += r["unparsed"]
            for name, number in r["filled"].items():
                total.filled[name] = total.filled.get(name, 0) + number
            found[key] = total, days + 1
        return found

    # --- comparing ---------------------------------------------------------------------------

    def _compare(self, now: datetime, open_keys: set[tuple[str, str, str, str]]) -> list[Problem]:
        current = self._count(now - WINDOW, now)
        self._keep_hour(now.date(), current)
        problems: list[Problem] = []
        for (name, kind), (before, days) in self._before(now.date()).items():
            seen = current.get((name, kind), Counts(events=0, unparsed=0, filled={}))
            hourly = before.events // (days * 24)

            add = partial(_add, problems, name, kind)
            is_known = (name, kind, "volume", "") in open_keys
            low, high = (0.5, 3) if is_known else (0.1, 10)
            if hourly >= VOLUME_PER_HOUR and not hourly * low <= seen.events <= hourly * high:
                add("volume", now=seen.events, usual=hourly)
            if seen.events < MIN_NOW or before.events < MIN_BEFORE:
                # Too little to judge, so what is open stays open.
                problems += [
                    Problem(source_name=k[0], source_type=k[1], kind=k[2], subject=k[3])
                    for k in open_keys if k[:2] == (name, kind) and k[2] in ("field", "unparsed")
                ]  # fmt: skip
                continue
            for field in FIELDS:
                usual = before.filled.get(field, 0) / before.events
                share = seen.filled.get(field, 0) / seen.events
                limit = BACK if (name, kind, "field", field) in open_keys else LOST
                if usual >= USUAL and share < usual * limit:
                    add("field", field, now=round(share, 3), usual=round(usual, 3))
            usual, share = before.unparsed / before.events, seen.unparsed / seen.events
            if share > usual + (0.1 if (name, kind, "unparsed", "") in open_keys else 0.25):
                add("unparsed", now=round(share, 3), usual=round(usual, 3))
        return problems

    def _silent(self, now: datetime) -> list[Problem]:
        return [
            Problem(source_name=s.name, source_type="", kind="silent",
                    details={"last": f"{s.last_received:%Y-%m-%d %H:%M} UTC"})
            for s in SourceService(self.db).all()
            if s.is_enabled and s.silent_minutes and s.last_received
            and now - s.last_received > timedelta(minutes=s.silent_minutes)
        ]  # fmt: skip

    # --- keeping and telling -----------------------------------------------------------------

    def open(self) -> list[Problem]:
        return self._read("resolved_at IS NULL")

    def recent(self) -> list[Problem]:
        return self._read("resolved_at IS NULL OR resolved_at > now() - INTERVAL '7 days'")

    def _read(self, where: str) -> list[Problem]:
        rows = self.pg.all(
            "SELECT source_name, source_type, kind, subject, details, since, resolved_at "
            f"FROM source_problems WHERE {where} ORDER BY resolved_at DESC NULLS FIRST, since DESC"
        )
        return [Problem(**r) for r in rows]

    def check(self, now: datetime | None = None, *, fields: bool = True) -> list[Problem]:
        """`fields` is the slower part. The new problems come back."""
        now = now or datetime.now(UTC)
        known = {p.key: p for p in self.open()}
        kinds = {"silent"}
        found = self._silent(now)
        if fields:
            self._keep_days(now.date())
            kinds |= {"field", "unparsed", "volume"}
            found += self._compare(now, set(known))
        by_key = {p.key: p for p in found}
        new = [p for key, p in by_key.items() if key not in known]
        rules = self.rules.all() if new else []
        for problem in new:
            problem.since = now
            problem.details["rules"] = affected(problem, rules)
            self.pg.run(
                "INSERT INTO source_problems (source_name, source_type, kind, subject, details, "
                "since) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                [*problem.key, json.dumps(problem.details), now],
            )
            self._tell(problem, over=False)
        for key, problem in known.items():
            if key in by_key or problem.kind not in kinds:
                continue
            self.pg.run(
                "UPDATE source_problems SET resolved_at = %s WHERE source_name = %s AND "
                "source_type = %s AND kind = %s AND subject = %s AND resolved_at IS NULL",
                [now, *key],
            )
            self._tell(problem, over=True)
        self.pg.run("DELETE FROM source_problems WHERE resolved_at < now() - INTERVAL '90 days'")
        return new

    def _tell(self, problem: Problem, *, over: bool) -> None:
        titles = {"field": f"lost the field {problem.subject}", "unparsed": "is not understood",
                  "volume": "sends an unusual number of events", "silent": "is silent",
                  "mandatory": f"lost the mandatory field {problem.subject}"}  # fmt: skip
        what = f"Log source {problem.source_name} {titles[problem.kind]}"
        rules = problem.details.get("rules", [])
        text = "It is as before again." if over else problem.text
        if rules and not over:
            text += f"\n{len(rules)} rules depend on it: {', '.join(rules[:10])}" + (
                " and others." if len(rules) > 10 else "."
            )
        since = problem.since or datetime.now(UTC)
        self.delivery.queue(
            "source", f"source:{':'.join(problem.key)}:{since.timestamp():.0f}:{over}",
            f"Over: {what}" if over else what, text, link="/sources", severity="medium",
        )  # fmt: skip


def _add(
    to: list[Problem], source_name: str, source_type: str, what: Any, subject: str = "",
    **details: Any,
) -> None:  # fmt: skip
    to.append(Problem(source_name=source_name, source_type=source_type, kind=what,
                      subject=subject, details=details))  # fmt: skip


def affected(problem: Problem, rules: list[Rule]) -> list[str]:
    """Names of the rules that are on and need what is missing."""
    if problem.kind == "volume":
        return []
    found = []
    for rule in rules:
        if not rule.is_enabled:
            continue
        # Rules without sources of their own may use every source, and stay with the others.
        if rule.sources and problem.source_type and problem.source_type not in rule.sources:
            continue
        needs = required_fields(rule.logic)
        if problem.kind == "field":
            if problem.subject in needs:
                found.append(rule.code or rule.name)
        elif rule.sources and problem.source_type in rule.sources:
            found.append(rule.code or rule.name)
    return sorted(found)


def by_source_type(problems: list[Problem]) -> dict[str, list[Problem]]:
    found: dict[str, list[Problem]] = defaultdict(list)
    for problem in problems:
        found[problem.source_type].append(problem)
    return found
