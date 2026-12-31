"""Tools about events, people, computers and addresses.

A tool only reads. Queries are written in the search language, whose values become bound
parameters, so neither a question nor a language model can bring its own SQL here.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.ai.assistant import AskRequest, AskResponse
from app.ai.soc.model import EventRef, Evidence, Period
from app.ai.soc.run import Run, tool
from app.core.errors import BadRequestError
from app.services.documents import DocumentService
from app.services.semantic import TimeRange
from app.siem.alerts import AlertService
from app.siem.assets import AssetService
from app.siem.behavior import BehaviorService
from app.siem.cases import CaseService
from app.siem.chains import ChainService
from app.siem.clusters import ClusterService
from app.siem.detections import RuleService
from app.siem.hunts import HuntService
from app.siem.intel import IntelService, classify_value
from app.siem.investigation import Analysis, Investigator
from app.siem.ioc import extract
from app.siem.logs import LogSearchService
from app.siem.posture import Posture
from app.siem.query import field_query, quote
from app.siem.schema import is_public
from app.siem.soc import SocService

_EXAMPLE = ("event_id", "timestamp", "source_name", "source_type", "category", "action", "outcome",
            "severity", "user", "target_user", "host", "src_ip", "dst_ip", "dst_port", "process",
            "command_line", "domain", "file_hash", "rule_name", "threat_indicator",
            "message")  # fmt: skip
_ADMIN_PORTS = "22,135,445,3389,5985,5986"


class Args(BaseModel):
    model_config = ConfigDict(extra="ignore")
    start: datetime | None = Field(default=None, description="ISO time, instead of hours")
    end: datetime | None = Field(default=None, description="ISO time")
    hours: float = Field(default=24, gt=0, le=24 * 730, description="how far back")
    label: str = Field(default="", max_length=80, exclude=True)

    @field_validator("start", "end", mode="before")
    @classmethod
    def _empty(cls, value: Any) -> Any:
        return None if value == "" else value  # models fill in every argument

    def period(self, now: datetime) -> Period:
        if self.start and self.end and self.end > self.start:
            label = self.label or f"{_time(self.start)} to {_time(self.end)}"
            return Period(start=self.start, end=self.end, label=label)
        found = Period.last(self.hours, now=now)
        return found.model_copy(update={"label": self.label}) if self.label else found


class SearchArgs(Args):
    query: str = Field(max_length=2000, description="in the search language")
    title: str = Field(default="", max_length=120, description="what is searched, in a few words")


class CountArgs(SearchArgs):
    field: str = Field(max_length=60, description="event field to group by, such as src_ip")
    limit: int = Field(default=10, ge=1, le=50)


class EntityArgs(Args):
    kind: Literal["user", "host", "address"]
    value: str = Field(min_length=1, max_length=255)
    hours: float = Field(default=168, gt=0, le=24 * 365)


class IndicatorArgs(Args):
    value: str = Field(min_length=2, max_length=2000, description="address, domain, URL or hash")
    hours: float = Field(default=24 * 30, gt=0, le=24 * 365)


class TextArgs(Args):
    text: str = Field(max_length=20_000)


class AskArgs(Args):
    question: str = Field(min_length=3, max_length=1000)


class LogonArgs(Args):
    user: str = Field(default="", max_length=255)
    host: str = Field(default="", max_length=255)


class HuntArgs(Args):
    topic: str = Field(default="", max_length=300, description="what to look for")
    technique: str = Field(default="", max_length=20)
    hours: float = Field(default=168, gt=0, le=24 * 90)


@dataclass
class Services:
    """What tools may use. The module that carries out response actions is not part of it."""

    logs: LogSearchService
    hunts: HuntService
    clusters: ClusterService
    alerts: AlertService
    cases: CaseService
    chains: ChainService
    investigator: Investigator
    behavior: BehaviorService
    intel: IntelService
    assets: AssetService
    rules: RuleService
    soc: SocService
    posture: Callable[[], Posture]
    integrations: Callable[[], list[Any]]
    documents: DocumentService
    ask: Callable[[AskRequest], AskResponse]


class Base:
    """Shared by all tools."""

    def __init__(self, services: Services) -> None:
        self.s = services

    def events(
        self, title: str, query: str, period: Period, *, examples: int = 5, newest: bool = True
    ) -> Evidence:
        """How many events a search finds, with the ids, times and sources of some of them."""
        time_range = TimeRange(start=period.start, end=period.end)
        where, params = self.s.logs.where(query, time_range)
        count, first, last, sources = self.s.logs.db.query(
            "SELECT count(), min(e.timestamp), max(e.timestamp), "
            f"arraySort(groupUniqArray(12)(e.source_name)) FROM {self.s.logs.table} WHERE {where}",
            params,
        ).rows[0]
        found = Evidence(
            kind="events", title=title, count=int(count), query=query, start=period.start,
            end=period.end,
        )  # fmt: skip
        if not count:
            found.text = f"No events {period.when}"
            return found
        found.first_seen, found.last_seen, found.sources = first, last, list(sources)
        found.text = f"{int(count):,} {'event' if count == 1 else 'events'} {_span(first, last)}"
        if examples:
            rows = self.s.logs.db.query(
                f"SELECT {', '.join(f'e.{c} AS {c}' for c in _EXAMPLE)} FROM {self.s.logs.table} "
                f"WHERE {where} ORDER BY e.timestamp {'DESC' if newest else 'ASC'}, e.event_id "
                f"LIMIT {int(examples)}", params,
            ).dicts()  # fmt: skip
            found.events = [event_ref(r) for r in rows]
        return found

    def top(self, query: str, period: Period, field: str, limit: int = 10) -> list[tuple[str, int]]:
        time_range = TimeRange(start=period.start, end=period.end)
        return self.s.logs.top_values(query, time_range, field, limit).values

    def from_analysis(self, run: Run, analysis: Analysis, period: Period, kind: Any) -> None:
        """Takes over what the investigation module found."""
        for item in analysis.observations:
            ref = run.add(Evidence(
                kind="events" if item.query else kind, title=item.text.split(":")[0][:120],
                text=item.text, first_seen=item.at, query=item.query,
                start=period.start if item.query else None,
                end=period.end if item.query else None,
                events=self._refs(item.events),
            ))  # fmt: skip
            run.fact(item.text if item.text.endswith(".") else f"{item.text}.", ref)
        for text in analysis.hypotheses:
            run.hypothesis(text)
        for text in analysis.recommendations:
            run.advise(text)
        for text in analysis.limits:
            run.limit(text)

    def _refs(self, ids: list[str]) -> list[EventRef]:
        if not ids:
            return []
        rows = self.s.logs.db.query(
            f"SELECT {', '.join(f'e.{c} AS {c}' for c in _EXAMPLE)} FROM {self.s.logs.table} "
            "WHERE e.event_id IN {ids:Array(UUID)} ORDER BY e.timestamp LIMIT 20", {"ids": ids},
        ).dicts()  # fmt: skip
        return [event_ref(r) for r in rows]


class EventTools(Base):
    @tool("Search events", "Finds events with a search and shows examples.", "logs:read")
    def search_events(self, run: Run, a: SearchArgs) -> None:
        period = a.period(run.now)
        title = a.title or f"Events for {a.query}"
        found = self.events(title, a.query, period, examples=10)
        ref = run.add(found)
        run.subject.query, run.subject.start, run.subject.end = a.query, period.start, period.end
        if not found.count:
            run.headline(f"{title}: nothing {period.when}.")
            run.limit(
                "No match can also mean that no log source reports this. The log sources page "
                "shows what arrives."
            )
            run.suggest("Which log sources are silent or failing?")
            return
        run.headline(f"{title}: {found.count:,} {period.when}.")
        run.fact(f"{title}: {found.text}.", ref)
        for field, noun in (("user", "accounts"), ("host", "computers"), ("src_ip", "sources")):
            values = self.top(a.query, period, field, 5)
            if len(values) > 1 or (values and found.count > 1):
                run.fact(f"Most frequent {noun}: " + ", ".join(
                    f"{v} ({n:,})" for v, n in values) + ".", ref)  # fmt: skip
                run.know({"src_ip": "ip"}.get(field, field), *(v for v, _ in values))
        run.suggest("Do these events indicate lateral movement?",
                    "Which users and computers are affected?")  # fmt: skip

    @tool("Count events", "Counts events per value of a field, highest first.", "logs:read")
    def count_events(self, run: Run, a: CountArgs) -> None:
        period = a.period(run.now)
        values = self.top(a.query, period, a.field, a.limit)
        title = a.title or f"{a.field} of events for {a.query or 'everything'}"
        ref = run.add(Evidence(
            kind="table", title=title, query=a.query, start=period.start, end=period.end,
            columns=[a.field, "events"], rows=[[v, n] for v, n in values],
            text=f"{len(values)} values {period.when}",
        ))  # fmt: skip
        run.headline(f"{title}, {period.label}.")
        if values:
            run.fact(f"{values[0][0]} comes first with {values[0][1]:,} events.", ref)
            kind = {"src_ip": "ip", "dst_ip": "ip"}.get(a.field, a.field)
            run.know(kind, *(v for v, _ in values))
        else:
            run.fact("No event has a value in this field.", ref)

    @tool(
        "Suspicious logons",
        "Failed logons by source, sources that failed often and then succeeded, logons that "
        "match threat intelligence, and alerts about access.",
        "logs:read",
        "alerts:read",
    )
    def suspicious_logons(self, run: Run, a: LogonArgs) -> None:
        period = a.period(run.now)
        scope = "".join(
            f" {field_query(n, v)}" for n, v in (("user", a.user), ("host", a.host)) if v
        )
        everything = f"action:logon{scope}"
        failed = self.events("Failed logons", f"action:logon outcome:failure{scope}", period)
        where, params = self.s.logs.where(everything, TimeRange(start=period.start, end=period.end))
        total = int(
            self.s.logs.db.query(
                f"SELECT count() FROM {self.s.logs.table} WHERE {where}", params
            ).rows[0][0]
        )
        found = 0
        if failed.count:
            ref = run.add(failed)
            sources = self.top(failed.query, period, "src_ip", 5)
            run.fact(f"{failed.count:,} of {total:,} logons failed.", ref)
            if sources:
                run.fact("Most failures came from " + ", ".join(
                    f"{v} ({n:,})" for v, n in sources) + ".", ref)  # fmt: skip
                run.know("ip", *(v for v, _ in sources))
        for source, bad, users, user, at in self._guessed(where, params):
            found += 1
            who = "one account" if users == 1 else f"{users} accounts"
            query = f"action:logon {field_query('src_ip', source)}{scope}"
            ref = run.add(self.events(f"Logons from {source}", query, period, newest=False))
            run.know("ip", source)
            run.know("user", user)
            run.fact(f"{source} failed {bad:,} times for {who} and then signed in as {user} at "
                     f"{_time(at)}.", ref)  # fmt: skip
            run.hypothesis(
                f"The password of {user} may have been guessed from {source}. What the account did "
                "after the logon would show it.", ref)  # fmt: skip
            run.advise(f"Ask {user} about the logon, and look at what the account did afterwards.")
        known = self.events("Logons that match threat intelligence",
                            f"action:logon threat_indicator:*{scope}", period)  # fmt: skip
        if known.count:
            found += 1
            ref = run.add(known)
            run.fact(f"{known.count:,} logons involve a value that threat intelligence knows.", ref)
        alerts = self._access_alerts(period, a.user or a.host)
        for alert in alerts[:8]:
            found += 1
            ref = run.add(alert_evidence(alert))
            run.fact(f"Alert, {alert.severity}: {alert.title}.", ref)
            for name, values in alert.entities.items():
                run.know({"src_ip": "ip", "dst_ip": "ip", "target_user": "user"}.get(name, name),
                         *values)  # fmt: skip
        run.subject.alert_ids = [alert.id for alert in alerts[:20]]
        run.subject.query = everything if found or failed.count else ""
        run.subject.start, run.subject.end = period.start, period.end
        run.headline(
            f"{total:,} logons {period.when}, and {failed.count:,} of them failed. "
            + (f"{found} {'thing deserves' if found == 1 else 'things deserve'} a look."
               if found else "Nothing stands out.")
        )  # fmt: skip
        if not found and failed.count:
            run.hypothesis("The failures look like ordinary typing errors: no source failed often "
                           "and then succeeded.")  # fmt: skip
        if not total:
            run.limit("No source reported a logon in this period.")
        run.suggest("Do these events indicate lateral movement?",
                    "Which users and computers are affected?")  # fmt: skip

    def _guessed(self, where: str, params: dict[str, Any]) -> list[tuple[Any, ...]]:
        """Sources with at least five failures before a success."""
        return self.s.logs.db.query(
            "SELECT s, countIf(o = 'failure' AND t < ok) AS bad, "
            "uniqExactIf(u, o = 'failure') AS users, argMinIf(u, t, o = 'success' AND t = ok) AS "
            "who, any(ok) FROM (SELECT e.src_ip AS s, e.outcome AS o, e.timestamp AS t, "
            "e.user AS u, maxIf(e.timestamp, e.outcome = 'success') OVER (PARTITION BY e.src_ip) "
            f"AS ok FROM {self.s.logs.table} WHERE {where} AND e.src_ip != '') "
            "WHERE ok > toDateTime64('1971-01-01', 3, 'UTC') GROUP BY s HAVING bad >= 5 "
            "ORDER BY bad DESC LIMIT 5", params,
        ).rows  # fmt: skip

    def _access_alerts(self, period: Period, value: str) -> list[Any]:
        wanted = {"T1110", "T1078", "T1133", "T1621", "T1556", "T1539", "T1550"}
        page = self.s.alerts.page(page_size=200, start=period.start, end=period.end, search=value,
                                  sort="risk")  # fmt: skip
        return [a for a in page.alerts if {m[:5] for m in a.mitre} & wanted
                and a.status not in ("resolved", "false_positive")]  # fmt: skip

    @tool(
        "Investigate a user, computer or address",
        "Everything known about one user, host or address: events, failed logons, alerts, "
        "unusual behavior and the asset.",
        "logs:read",
        "alerts:read",
    )
    def investigate_entity(self, run: Run, a: EntityArgs) -> None:
        period = a.period(run.now)
        days = max(1, round((run.now - period.start).total_seconds() / 86_400))
        analysis = self.s.investigator.entity(a.kind, a.value, days, period.start, period.end)
        before = len(run.statements)
        self.from_analysis(run, analysis, period, "table")
        value = a.value.strip().lower()
        run.know({"address": "ip"}.get(a.kind, a.kind), value)
        page = self.s.alerts.page(page_size=20, search=value, start=period.start, end=period.end)
        for alert in page.alerts[:10]:
            if any(value in found for found in alert.entities.values()):
                run.add(alert_evidence(alert))
                run.subject.alert_ids.append(alert.id)
        name = {"user": "user", "host": "host", "address": "src_ip"}[a.kind]
        for field, noun in (("host", "computers"), ("src_ip", "addresses"), ("user", "accounts")):
            if field == name:
                continue
            values = self.top(field_query(name, value), period, field, 6)
            if values:
                run.fact(f"Seen with these {noun}: " + ", ".join(
                    f"{v} ({n:,})" for v, n in values) + ".",
                    run.evidence[0].ref if run.evidence else "")  # fmt: skip
                run.know({"src_ip": "ip"}.get(field, field), *(v for v, _ in values))
        run.subject.query = field_query(name, value)
        run.subject.start, run.subject.end = period.start, period.end
        alerts = len(run.subject.alert_ids)
        facts = len(run.statements) - before
        run.headline(
            f"{a.kind.capitalize()} {value}, {period.label}: "
            + (
                f"named in {alerts} {'alert' if alerts == 1 else 'alerts'}."
                if alerts
                else "not named in any alert."
            )
            + ("" if facts else " Nothing is known.")
        )
        run.suggest(f"Show a timeline for {a.kind} {value}",
                    f"Is there lateral movement by {a.kind} {value}?")  # fmt: skip

    @tool(
        "Check an indicator",
        "What threat intelligence says about an address, domain, URL or hash, and which events, "
        "computers and users met it.",
        "intel:read",
        "logs:read",
    )
    def check_indicator(self, run: Run, a: IndicatorArgs) -> None:
        classified = classify_value(a.value)
        if classified is None:
            raise BadRequestError(f"{a.value} is not an address, a domain, a URL or a hash.")
        kind, value = classified
        period = a.period(run.now)
        days = max(1, round((period.end - period.start).total_seconds() / 86_400))
        analysis = self.s.investigator.indicator(value, days)
        self.from_analysis(run, analysis, Period.last(days * 24, now=run.now), "indicator")
        run.know(kind, value)
        run.subject.values.setdefault(kind, []).append(value)
        text = quote(value) if kind != "ip" else f'"{value}"'
        nearby = self.events(f"Every event that contains {value}", text, period, examples=10)
        if nearby.count:
            ref = run.add(nearby)
            run.fact(f"{nearby.count:,} events contain {value}, {_span(nearby.first_seen,
                     nearby.last_seen)}, from {_list(nearby.sources)}.", ref)  # fmt: skip
            for field, noun in (("host", "Computers"), ("user", "Accounts")):
                values = self.top(text, period, field, 8)
                if values:
                    run.fact(f"{noun} in these events: " + ", ".join(
                        f"{v} ({n:,})" for v, n in values) + ".", ref)  # fmt: skip
                    run.know(field, *(v for v, _ in values))
            run.subject.query = text
            run.subject.start, run.subject.end = period.start, period.end
        page = self.s.alerts.page(page_size=20, search=value, start=period.start, end=period.end)
        for alert in page.alerts[:8]:
            ref = run.add(alert_evidence(alert))
            run.fact(f"Alert, {alert.severity}: {alert.title}.", ref)
            run.subject.alert_ids.append(alert.id)
        if kind == "ip" and not is_public(value):
            run.limit(f"{value} is an internal address. Threat intelligence is not asked about it.")
        seen = f"in {nearby.count:,} events" if nearby.count else "not in any event"
        run.headline(
            f"{value} appears {seen} {period.when}, and in "
            f"{len(page.alerts)} {'alert' if len(page.alerts) == 1 else 'alerts'}."
        )
        run.suggest("Which users and computers are affected?", "Show a timeline for this")

    @tool(
        "Find indicators in a text",
        "Finds addresses, domains, URLs and hashes in a report, and checks which were seen here.",
        "intel:read",
        "logs:read",
    )
    def extract_indicators(self, run: Run, a: TextArgs) -> None:
        period = a.period(run.now)
        items = extract(a.text, limit=60)
        rows: list[list[Any]] = []
        for kind, value in items:
            if kind not in ("ip", "domain", "url", "hash"):
                continue
            found = self.events(f"Events with {value}", quote(value) if kind != "ip"
                                else f'"{value}"', period, examples=3)  # fmt: skip
            rows.append([kind, value, found.count or 0])
            run.know(kind, value)
            if found.count:
                ref = run.add(found)
                run.fact(f"{value} was seen here: {found.text}.", ref)
        ref = run.add(Evidence(kind="table", title="Indicators in the text", rows=rows,
                               columns=["kind", "value", "events here"],
                               text=f"{len(rows)} indicators"))  # fmt: skip
        seen = sum(1 for r in rows if r[2])
        run.fact(f"The text names {len(rows)} indicators, and {seen} of them occur in events "
                 f"{period.when}.", ref)  # fmt: skip
        run.headline(f"{seen} of {len(rows)} indicators from the text were seen here.")
        if len(rows) > seen:
            run.advise("Add the others to the indicators, so that a future event raises an alert.")

    @tool(
        "Answer with a table",
        "Counts and rankings over events and alerts, from a question in plain words.",
        "assistant:use",
    )
    def ask_data(self, run: Run, a: AskArgs) -> None:
        answer = self.s.ask(AskRequest(question=a.question))
        if answer.status != "answered":
            message = answer.message or (
                answer.clarification.question if answer.clarification else "")  # fmt: skip
            if answer.status in ("blocked", "failed"):
                run.limit(message)
                message = (
                    "I could not turn this question into a search. Ask in other words, or name \
an alert, a case, a user, a computer or an address."
                )
            run.headline(message or "This question could not be turned into a query.")
            if answer.clarification:
                run.suggest(*answer.clarification.options)
            return
        ref = run.add(Evidence(
            kind="table", title=answer.title or a.question, columns=answer.columns,
            rows=[[str(v) if isinstance(v, datetime) else v for v in r] for r in answer.rows[:50]],
            text=f"{len(answer.rows)} rows. SQL: {answer.sql}",
        ))  # fmt: skip
        run.headline(answer.explanation or answer.title)
        run.fact(answer.explanation, ref)
        for text in answer.assumptions:
            run.limit(text)

    @tool("Hunt", "Runs the prepared hunting searches that fit a topic or an ATT&CK technique.",
          "logs:read")  # fmt: skip
    def hunt(self, run: Run, a: HuntArgs) -> None:
        from app.siem.hunts import TEMPLATES

        period = a.period(run.now)
        words = {w for w in a.topic.lower().split() if len(w) > 3}
        usable = [t for t in TEMPLATES if "..." not in t.query]
        scored = [
            (3 * any(m.startswith(a.technique[:5]) for m in t.mitre if a.technique)
             + sum(w.rstrip("s") in f"{t.title} {t.question} {t.group}".lower() for w in words), t)
            for t in usable
        ]  # fmt: skip
        chosen = [t for score, t in sorted(scored, key=lambda x: -x[0]) if score][:6] or usable
        hits = 0
        for template in chosen:
            found = self.events(template.title, template.query, period)
            if not found.count:
                continue
            hits += 1
            ref = run.add(found)
            run.fact(f"{template.question} {found.text}. Search: {template.query}", ref)
        empty = len(chosen) - hits
        run.headline(f"I ran {len(chosen)} hunting searches {period.when}: {hits} found "
                     "events.")  # fmt: skip
        if empty:
            run.fact(f"{empty} searches found nothing.")
        run.hypothesis("These searches show what is worth reading, not what is bad. Compare them "
                       "with what is usual for these computers.")  # fmt: skip
        run.advise("Save a search that found something useful, and turn it into a rule.")

    @tool("Group similar events", "Clusters events by the pattern of their text, unusual first.",
          "logs:read")  # fmt: skip
    def group_events(self, run: Run, a: SearchArgs) -> None:
        period = a.period(run.now)
        result = self.s.clusters.find(a.query, TimeRange(start=period.start, end=period.end), 10)
        for item in result.clusters:
            ref = run.add(Evidence(
                kind="events", title=item.title[:120], count=item.events, query=item.query,
                start=period.start, end=period.end, first_seen=item.first_seen,
                last_seen=item.last_seen, text=f"{item.events:,} similar events",
            ))  # fmt: skip
            why = "; ".join(item.reasons)
            run.fact(f"{item.events:,} events like: {item.title[:160]}." + (f" {why}." if why else
                     ""), ref)  # fmt: skip
        run.headline(f"{result.events:,} events {period.when} fall into "
                     f"{len(result.clusters)} groups.")  # fmt: skip


# --- shared text -----------------------------------------------------------------------------


def event_ref(row: dict[str, Any]) -> EventRef:
    who = f" by {row['user']}" if row.get("user") else ""
    where = f" on {row['host']}" if row.get("host") else ""
    source = f" from {row['src_ip']}" if row.get("src_ip") else ""
    target = f" to {row['dst_ip']}" if row.get("dst_ip") else ""
    what = str(row.get("action") or "event").replace("_", " ")
    outcome = {"failure": " failed", "success": ""}.get(str(row.get("outcome")), "")
    detail = str(row.get("message") or row.get("command_line") or row.get("rule_name") or "")
    text = f"{what}{outcome}{who}{where}{source}{target}"
    if detail and detail.lower() not in text:
        text += f": {detail[:200]}"
    keep = {k: v for k, v in row.items() if v not in ("", 0, None)
            and k not in ("event_id", "timestamp", "source_name", "source_type")}  # fmt: skip
    return EventRef(id=str(row["event_id"]), timestamp=row["timestamp"], source=row["source_name"],
                    type=row["source_type"], text=text[:1].upper() + text[1:],
                    fields=keep)  # fmt: skip


def alert_evidence(alert: Any) -> Evidence:
    first = alert.evidence[0] if alert.evidence else None
    return Evidence(
        kind="alert", title=alert.title, count=alert.event_count, first_seen=alert.first_seen,
        last_seen=alert.last_seen, link=f"/alerts/{alert.id}",
        text=f"{alert.severity} alert of the rule {alert.rule_name}, {alert.status}, risk "
             f"{alert.risk_score}, techniques {', '.join(alert.mitre) or 'none'}",
        query=first.query if first else "", start=first.start if first else None,
        end=first.end if first else None,
    )  # fmt: skip


def _time(value: datetime | None) -> str:
    return value.strftime("%d %b %H:%M:%S UTC") if value else "an unknown time"


def _span(first: datetime | None, last: datetime | None) -> str:
    if first == last:
        return f"at {_time(first)}"
    if first and last and last - first < timedelta(seconds=1):
        return f"at {_time(first)}"
    return f"from {_time(first)} to {_time(last)}"


def _list(values: list[str], most: int = 4) -> str:
    more = f" and {len(values) - most} more" if len(values) > most else ""
    return ", ".join(values[:most]) + more


ADMIN_PORTS = _ADMIN_PORTS
span, moment, listed = _span, _time, _list
