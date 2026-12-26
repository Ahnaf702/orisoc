"""Tools about alerts, cases, attack chains and the techniques of ATT&CK."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from app.ai.soc.model import Evidence, Period
from app.ai.soc.run import Run, tool
from app.ai.soc.tools import (
    ADMIN_PORTS,
    Args,
    Base,
    alert_evidence,
    event_ref,
    listed,
    moment,
    span,
)
from app.core.errors import NotFoundError
from app.services.semantic import TimeRange
from app.siem.alerts import Alert, counted
from app.siem.cases import Case
from app.siem.query import field_query
from app.siem.rulebook import tactics, techniques

MAX_ALERTS = 25
_KINDS = {"user": "user", "target_user": "user", "host": "host", "src_ip": "ip", "dst_ip": "ip",
          "domain": "domain", "file_hash": "hash"}  # fmt: skip


class SubjectArgs(Args):
    alert: UUID | None = Field(default=None, description="id of an alert")
    case: int | None = Field(default=None, ge=1, description="number of a case")
    alerts: list[UUID] = Field(default_factory=list, max_length=100, description="ids of alerts")
    user: str = Field(default="", max_length=255)
    host: str = Field(default="", max_length=255)
    address: str = Field(default="", max_length=60)
    query: str = Field(default="", max_length=2000, description="a search for events")
    related: bool = Field(default=False, description="with the alerts that belong to an alert")


class TacticArgs(SubjectArgs):
    tactic: str = Field(max_length=40, description="such as lateral-movement or exfiltration")


class TechniqueArgs(SubjectArgs):
    techniques: list[str] = Field(default_factory=list, max_length=20, description="such as T1110")


class AlertListArgs(Args):
    severity: list[Literal["informational", "low", "medium", "high", "critical"]] = Field(
        default_factory=list
    )
    status: Literal["open", "all"] = "open"
    value: str = Field(default="", max_length=255, description="user, host, address or title")
    hours: float = Field(default=168, gt=0, le=24 * 365)


class CaseListArgs(Args):
    status: Literal["open", "all"] = "open"


@dataclass
class Scope:
    title: str
    alerts: list[Alert]
    period: Period
    queries: list[str] = field(default_factory=list)
    case: Case | None = None


# How activity of a tactic looks in events: (title, search, technique, what is counted for each
# value, and from how many on it stands out). The counts are across computers.
_SIGNS: dict[str, tuple[tuple[str, str, str, str, str, int], ...]] = {
    "lateral-movement": (
        ("Accounts that signed in to several computers over the network",
         "action:logon outcome:success source_type:windows fields.LogonType:3,10",
         "T1021", "user", "host", 3),
        ("Internal addresses that reached several computers on ports for remote administration",
         f"direction:internal outcome:success dst_port:{ADMIN_PORTS}", "T1021", "src_ip",
         "dst_ip", 3),
        ("Sources that signed in to several computers", "action:logon outcome:success",
         "T1078", "src_ip", "host", 3),
        ("Programs for remote execution",
         "action:process_start process:psexec.exe,psexesvc.exe,wmic.exe,winrs.exe,wsmprovhost.exe",
         "T1569.002", "host", "process", 1),
        ("New services", "action:service_installed", "T1543.003", "host", "process", 1),
    ),
    "credential-access": (
        ("Sources with many failed logons", "action:logon outcome:failure", "T1110", "src_ip",
         "user", 3),
        ("Access to the memory of processes", "action:process_accessed", "T1003.001", "host",
         "process", 1),
    ),
    "exfiltration": (
        ("Large transfers to the outside", "direction:outbound bytes_out>50000000", "T1048",
         "src_ip", "dst_ip", 1),
    ),
    "command-and-control": (
        ("Contacts with known indicators", "threat_indicator:*", "T1071", "host",
         "threat_indicator", 1),
    ),
    "persistence": (
        ("New services and tasks", "action:service_installed,task_created", "T1543.003", "host",
         "process", 1),
        ("New accounts and memberships", "action:account_created,group_member_added", "T1136",
         "user", "target_user", 1),
    ),
    "defense-evasion": (
        ("Logs that were cleared or turned off", "action:log_cleared,logging_disabled", "T1070.001",
         "host", "user", 1),
    ),
    "privilege-escalation": (
        ("Use of higher privileges", "action:privilege_use", "T1548", "user", "host", 1),
        ("Members added to groups", "action:group_member_added", "T1098", "user", "target_user", 1),
    ),
    "impact": (
        ("Accounts that changed very many files", "action:file_changed", "T1486", "user",
         "file_path", 200),
    ),
}  # fmt: skip


class CaseTools(Base):
    # --- subjects ---

    def _case(self, number: int) -> Case:
        row = self.s.cases.pg.one("SELECT id FROM cases WHERE number = %s", [number])
        if row is None:
            raise NotFoundError(f"There is no case #{number}.")
        return self.s.cases.get(row["id"])

    def _scope(self, run: Run, a: SubjectArgs) -> Scope:
        """The alerts and searches that the arguments mean. Without any, the open alerts."""
        if a.case:
            case = self._case(a.case)
            alerts = self.s.cases.alerts_of(case.id)
            run.subject.case_id = case.id
            return self._around(run, f"Case #{case.number}: {case.title}", alerts, a, case)
        if a.alert:
            alert = self.s.alerts.get(a.alert)
            run.subject.alert_id = alert.id
            if a.related:
                return self._with_related(run, alert, a)
            return self._around(run, alert.title, [alert], a)
        values = {"user": a.user, "host": a.host, "address": a.address}
        if kind := next((k for k, v in values.items() if v), ""):
            value, period = values[kind].strip().lower(), a.period(run.now)
            page = self.s.alerts.page(page_size=100, search=value, start=period.start,
                                      end=period.end)  # fmt: skip
            alerts = [x for x in page.alerts if any(value in v for v in x.entities.values())]
            name = {"user": "user", "host": "host", "address": "src_ip"}[kind]
            query = field_query(name, value) if kind != "address" else f'"{value}"'
            run.know({"address": "ip"}.get(kind, kind), value)
            return Scope(f"{kind.capitalize()} {value}", alerts, period, [query])
        if a.alerts:
            return self._around(run, "The alerts of the last answer",
                                self.s.alerts.many(a.alerts), a, extra=a.query)  # fmt: skip
        period = a.period(run.now)
        if a.query:
            return Scope(f"Events for {a.query}", [], period, [a.query])
        page = self.s.alerts.page(page_size=100, status=["new", "investigating"], sort="risk",
                                  start=period.start, end=period.end)  # fmt: skip
        return Scope(f"Open alerts {period.when}", page.alerts, period)

    def _with_related(self, run: Run, alert: Alert, a: SubjectArgs) -> Scope:
        """The attack chain of an alert, or else the other alerts about the same values."""
        if chain := self.s.chains.of_alert(alert.id):
            run.subject.chain_id = chain.id
            run.add(self._chain_evidence(chain))
            return self._around(run, chain.title, self.s.chains.members(chain), a)
        others = self.s.alerts.related(alert)
        title = f"{alert.title} and {counted(len(others), 'related alert')}"
        return self._around(run, title if others else alert.title, [alert, *others], a)

    @staticmethod
    def _around(
        run: Run, title: str, alerts: list[Alert], a: SubjectArgs, case: Case | None = None,
        extra: str = "",
    ) -> Scope:  # fmt: skip
        period = a.period(run.now)
        if alerts:
            start = min(x.first_seen for x in alerts)
            end = max(x.last_seen for x in alerts) + timedelta(milliseconds=1)
            period = Period(start=start, end=end, label=f"{moment(start)} to {moment(end)}")
        elif case:
            period = Period(start=case.created_at - timedelta(days=1), end=run.now,
                            label="the time of the case")  # fmt: skip
        for alert in alerts:
            for name, values in alert.entities.items():
                if name in _KINDS:
                    run.know(_KINDS[name], *values)
        run.subject.alert_ids = [x.id for x in alerts[:50]]
        run.subject.start, run.subject.end = period.start, period.end
        return Scope(title, sorted(alerts, key=lambda x: x.first_seen), period,
                     [extra] if extra else [], case)  # fmt: skip

    def _alert_with_events(self, alert: Alert, examples: int = 3) -> Evidence:
        """The alert, and some of the events behind it."""
        found = alert_evidence(alert)
        for step in alert.evidence[:3]:
            end = max(step.end, step.start) + timedelta(milliseconds=1)
            period = Period(start=step.start, end=end, label="")
            events = self.events(step.label, step.query, period, examples=examples, newest=False)
            found.events += [e for e in events.events if e.id not in {x.id for x in found.events}]
            found.sources = sorted({*found.sources, *events.sources})
        return found

    # --- alerts ---

    @tool("List alerts", "Alerts by severity, state, name or value, the riskiest first.",
          "alerts:read")  # fmt: skip
    def list_alerts(self, run: Run, a: AlertListArgs) -> None:
        period = a.period(run.now)
        page = self.s.alerts.page(
            page_size=20, severity=list(a.severity) or None, search=a.value, sort="risk",
            status=["new", "investigating"] if a.status == "open" else None, start=period.start,
            end=period.end,
        )  # fmt: skip
        state = "open " if a.status == "open" else ""
        level = f"{' or '.join(a.severity)} " if a.severity else ""
        about = f" about {a.value}" if a.value else ""
        run.headline(f"{page.total} {state}{level}{'alert' if page.total == 1 else 'alerts'}{about}"
                     f" {period.when}.")  # fmt: skip
        for alert in page.alerts[:12]:
            ref = run.add(alert_evidence(alert))
            run.fact(f"{alert.severity.capitalize()}, risk {alert.risk_score}: {alert.title} "
                     f"({moment(alert.last_seen)}).", ref)  # fmt: skip
        run.subject.alert_ids = [x.id for x in page.alerts]
        if page.alerts:
            run.subject.alert_id = page.alerts[0].id if len(page.alerts) == 1 else None
            run.advise("Begin with the first one: it has the highest risk.")
            run.suggest(f"Investigate alert {page.alerts[0].id}",
                        "Which users and computers are affected?",
                        "Which ATT&CK techniques are relevant?")  # fmt: skip

    @tool("Explain an alert", "What an alert means, why the rule fired, and what to check.",
          "alerts:read", "logs:read")  # fmt: skip
    def explain_alert(self, run: Run, a: SubjectArgs) -> None:
        scope = self._scope(run, a)
        for alert in scope.alerts[:3]:
            self._explain(run, alert)

    def _explain(self, run: Run, alert: Alert) -> str:
        from app.siem.detections import in_words

        ref = run.add(self._alert_with_events(alert, examples=5))
        run.headline(f"{alert.title}: {alert.description.rstrip('.')}.")
        run.fact(f"The rule {alert.rule_name} found {counted(alert.event_count, 'event')} "
                 f"{span(alert.first_seen, alert.last_seen)}.", ref)  # fmt: skip
        involved = []
        for name, label in (("user", "accounts"), ("target_user", "changed accounts"),
                            ("host", "computers"), ("src_ip", "sources"),
                            ("dst_ip", "destinations")):  # fmt: skip
            if values := alert.entities.get(name):
                involved.append(f"{label} {listed(values, 5)}")
        if involved:
            run.fact("Involved: " + "; ".join(involved) + ".", ref)
        rule = next((r for r in self.s.rules.all() if r.id == alert.rule_id), None)
        if rule:
            rule_ref = run.add(Evidence(
                kind="rule", title=rule.name, text=in_words(rule.logic), link="/detections",
            ))  # fmt: skip
            run.fact(f"The rule waits for: {in_words(rule.logic)}", rule_ref)
            if rule.false_positives:
                run.hypothesis(f"A harmless cause is possible: {rule.false_positives}", rule_ref)
            for text in (rule.investigation, rule.response):
                run.advise(text, rule_ref)
        self._name_techniques(run, [alert], ref)
        if alert.threat_score:
            run.fact(f"Threat intelligence knows a value in it, with a score of "
                     f"{alert.threat_score}.", ref)  # fmt: skip
        if alert.risk_reasons:
            run.fact(f"The risk is {alert.risk_score}: " + "; ".join(alert.risk_reasons) + ".", ref)
        return ref

    @tool("Investigate an alert",
          "Explains an alert, and finds related alerts, the attack chain, the case, and other "
          "notable events of the same users, computers and addresses.",
          "alerts:read", "logs:read")  # fmt: skip
    def investigate_alert(self, run: Run, a: SubjectArgs) -> None:
        scope = self._scope(run, a)
        if not scope.alerts:
            run.headline("There is no alert to investigate.")
            return
        alert = max(scope.alerts, key=lambda x: x.risk_score)
        run.subject.alert_id = alert.id
        self._explain(run, alert)
        related = self.s.alerts.related(alert)
        for other in related[:8]:
            other_ref = run.add(alert_evidence(other))
            shared = [v for vs in alert.entities.values() for v in vs
                      if any(v in ws for ws in other.entities.values())]  # fmt: skip
            run.fact(f"Related alert, {other.severity}: {other.title}. Both name "
                     f"{listed(list(dict.fromkeys(shared)), 3) or 'the same values'}.",
                     other_ref)  # fmt: skip
        run.subject.alert_ids = [alert.id, *(o.id for o in related)]
        if chain := self.s.chains.of_alert(alert.id):
            run.subject.chain_id = chain.id
            chain_ref = run.add(self._chain_evidence(chain))
            stages = ", then ".join(s.title.lower() for s in chain.stages)
            run.fact(f"It is part of an attack chain of {len(chain.alert_ids)} alerts: {stages}.",
                     chain_ref)  # fmt: skip
            run.hypothesis(
                "The alerts of the chain may be one attack. They share values and "
                f"follow each other in the order of ATT&CK: {stages}.",
                chain_ref,
            )
        if case := self.s.cases.for_alert(alert.id):
            case_ref = run.add(_case_evidence(case))
            run.fact(f"It belongs to case #{case.number}, {case.title} ({case.status}).", case_ref)
            run.suggest(f"Summarize case #{case.number}")
        else:
            run.advise("Open a case when the related alerts tell the same story.")
        self._nearby(run, alert)
        run.suggest("Show a timeline of this alert", "Is there lateral movement?")

    def _nearby(self, run: Run, alert: Alert) -> None:
        """Notable events of the same subjects, six hours before and after."""
        hours = timedelta(hours=6)
        period = Period(start=alert.first_seen - hours, end=alert.last_seen + hours,
                        label="six hours before and after")  # fmt: skip
        for name in ("src_ip", "user", "host"):
            value = getattr(alert, name)
            if not value:
                continue
            query = f"{field_query(name, value)} severity>=medium"
            found = self.events(f"Notable events of {value}", query, period)
            if found.count:
                ref = run.add(found)
                kinds = self.top(query, period, "action", 4)
                run.fact(f"{value}, six hours before and after: {found.count:,} notable events ("
                         + ", ".join(f"{k.replace('_', ' ')} {n:,}" for k, n in kinds)
                         + f"), from {listed(found.sources)}.", ref)  # fmt: skip

    # --- cases ---

    @tool("List cases", "Cases with their state and severity.", "cases:read")
    def list_cases(self, run: Run, a: CaseListArgs) -> None:
        page = self.s.cases.page(page_size=20)
        cases = [c for c in page.cases if a.status == "all" or c.status != "closed"]
        run.headline(f"{len(cases) or 'No'} {'open ' if a.status == 'open' else ''}"
                     f"{'case' if len(cases) == 1 else 'cases'}.")  # fmt: skip
        for case in cases:
            ref = run.add(_case_evidence(case))
            owner = f"assigned to {case.assignee}" if case.assignee else "nobody works on it"
            run.fact(f"#{case.number}, {case.severity}: {case.title}. {case.status}, {owner}, "
                     f"{counted(case.alert_count, 'alert')}.", ref)  # fmt: skip
        if cases:
            run.subject.case_id = cases[0].id
            run.suggest(f"Summarize case #{cases[0].number}")
        if waiting := [c for c in cases if not c.assignee]:
            run.advise(f"Assign case #{waiting[0].number}, so that somebody owns it.")

    @tool("Summarize a case",
          "What is known about a case, what it may mean and what to do next.",
          "cases:read", "alerts:read", "logs:read")  # fmt: skip
    def summarize_case(self, run: Run, a: SubjectArgs) -> None:
        scope = self._scope(run, a)
        case = scope.case
        if case:
            ref = run.add(_case_evidence(case))
            run.fact(f"Case #{case.number} is {case.status} and {case.severity}, with "
                     f"{counted(len(scope.alerts), 'alert')}. "
                     + (f"{case.assignee} works on it." if case.assignee
                        else "Nobody works on it."), ref)  # fmt: skip
        if not scope.alerts:
            run.headline(f"{scope.title}: no alerts yet.")
            run.advise("Add the alerts that belong to the case, so that it can be analyzed.")
            return
        for alert in scope.alerts[:MAX_ALERTS]:
            ref = run.add(self._alert_with_events(alert, examples=2))
            run.fact(f"{moment(alert.first_seen)}: {alert.title} "
                     f"({counted(alert.event_count, 'event')}).", ref)  # fmt: skip
        hosts, users = self._affected(scope)
        run.fact(f"Affected so far: {counted(len(hosts), 'computer')} "
                 f"({listed([h[0] for h in hosts])}) and {counted(len(users), 'account')} "
                 f"({listed([u[0] for u in users])}).",
                 *(e.ref for e in run.evidence if e.kind == "alert"))  # fmt: skip
        analysis = self.s.investigator.of_alerts(scope.title, scope.alerts)
        for text in analysis.hypotheses:
            run.hypothesis(text)
        for text in analysis.recommendations[:8]:
            run.advise(text)
        for text in analysis.limits:
            run.limit(text)
        self._name_techniques(run, scope.alerts)
        length = scope.period.end - scope.period.start
        run.headline(f"{scope.title}. {counted(len(scope.alerts), 'alert')} over {_long(length)}, "
                     f"from {moment(scope.period.start)}.")  # fmt: skip
        run.suggest("Show the attack timeline", "Which users and computers are affected?",
                    "Is there lateral movement?")  # fmt: skip

    # --- analysis of a subject ---

    def _affected(self, scope: Scope) -> tuple[list[list[Any]], list[list[Any]]]:
        """Computers and accounts, from the alerts and from the events behind them."""
        hosts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        users: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        queries: list[tuple[str, Period]] = [(q, scope.period) for q in scope.queries]
        for alert in scope.alerts[:MAX_ALERTS]:
            for value in alert.entities.get("host", []):
                hosts[value][0] += 1
            for value in {*alert.entities.get("user", []), *alert.entities.get("target_user", [])}:
                users[value][0] += 1
            for step in alert.evidence[:3]:
                end = max(step.end, step.start) + timedelta(milliseconds=1)
                queries.append((step.query, Period(start=step.start, end=end, label="")))
        for query, period in dict.fromkeys((q, (p.start, p.end)) for q, p in queries):
            part = Period(start=period[0], end=period[1], label="")
            for name, found in (("host", hosts), ("user", users)):
                for value, count in self.top(query, part, name, 20):
                    found[value][1] += count
        return tuple(  # type: ignore[return-value]
            [[v, *n] for v, n in sorted(found.items(), key=lambda x: (-x[1][0], -x[1][1], x[0]))]
            for found in (hosts, users)
        )

    @tool("Find who and what is affected",
          "Computers and accounts of an alert, a case, a search or the open alerts, with owner and "
          "risk.", "alerts:read", "logs:read")  # fmt: skip
    def affected(self, run: Run, a: SubjectArgs) -> None:
        scope = self._scope(run, a)
        hosts, users = self._affected(scope)
        rows = []
        for name, alerts, events in hosts[:25]:
            asset = self.s.assets.for_entity(name)
            full = self.s.assets.get(asset["id"]) if asset else None
            rows.append([
                name, alerts, events, full.owner or "nobody" if full else "not in the inventory",
                {1: "low", 2: "medium", 3: "high", 4: "critical"}.get(full.criticality, "")
                if full else "", full.risk_score if full else None,
            ])  # fmt: skip
        run.know("host", *(h[0] for h in hosts))
        run.know("user", *(u[0] for u in users))
        host_ref = run.add(Evidence(
            kind="table", title="Computers", rows=rows, text=scope.title,
            columns=["computer", "alerts", "events", "owner", "importance", "risk"],
        ))  # fmt: skip
        user_ref = run.add(Evidence(
            kind="table", title="Accounts", rows=[list(u) for u in users[:25]], text=scope.title,
            columns=["account", "alerts", "events"],
        ))  # fmt: skip
        refs = [run.add(alert_evidence(x)) for x in scope.alerts[:8]]
        run.headline(f"{scope.title}: {counted(len(hosts), 'computer')} and "
                     f"{counted(len(users), 'account')} are involved.")  # fmt: skip
        if hosts:
            run.fact(f"Computers: {listed([h[0] for h in hosts], 10)}.", host_ref, *refs[:4])
        if users:
            run.fact(f"Accounts: {listed([u[0] for u in users], 10)}.", user_ref, *refs[:4])
        unknown = [str(r[0]) for r in rows if r[3] == "not in the inventory"]
        if unknown:
            run.advise(f"Add {listed(unknown)} to the asset inventory, with an owner.", host_ref)
        important = [str(r[0]) for r in rows if r[4] in ("high", "critical")]
        if important:
            run.advise(f"Look at {listed(important)} first: they matter most.", host_ref)
        run.hypothesis("Being named in an alert does not mean that a computer or an account is "
                       "compromised. The events show what happened there.")  # fmt: skip

    @tool("Build a timeline",
          "Alerts and events of an alert, a case, a user, a host, an address or a search, in the "
          "order of time.", "alerts:read", "logs:read")  # fmt: skip
    def timeline(self, run: Run, a: SubjectArgs) -> None:
        scope = self._scope(run, a)
        entries: list[tuple[datetime, str, str]] = []
        for alert in scope.alerts[:MAX_ALERTS]:
            ref = run.add(self._alert_with_events(alert, examples=2))
            entries.append((alert.first_seen, f"{alert.title} ({alert.severity} alert, "
                            f"{counted(alert.event_count, 'event')})", ref))  # fmt: skip
        for query in scope.queries:
            for first, count, text, event in self._steps(query, scope.period):
                ref = run.add(Evidence(
                    kind="events", title=text, text=f"{counted(count, 'event')} from "
                    f"{moment(first)}", count=count, first_seen=first, events=[event],
                    sources=[event.source], query=f"event_id:{event.id}",
                    start=first - timedelta(seconds=1), end=first + timedelta(seconds=1),
                ))  # fmt: skip
                entries.append((first, text + (f" ({count:,} times)" if count > 1 else ""), ref))
        entries.sort(key=lambda e: e[0])
        if not entries:
            run.headline(f"{scope.title}: nothing {scope.period.when}.")
            return
        run.add(Evidence(
            kind="table", title="Timeline", columns=["time (UTC)", "what", "evidence"],
            rows=[[f"{at:%Y-%m-%d %H:%M:%S}", text, ref] for at, text, ref in entries],
            text=scope.title,
        ))  # fmt: skip
        for at, text, ref in entries[:40]:
            run.fact(f"{moment(at)}: {text}", ref)
        run.headline(
            f"{scope.title}: {counted(len(entries), 'step')} from {moment(entries[0][0])} to "
            f"{moment(entries[-1][0])}."
        )
        stages = self._stages(scope.alerts)
        if len(stages) >= 2:
            run.hypothesis("In the order of ATT&CK this goes through "
                           f"{', '.join(stages)}. That fits one attack, and it can also be "
                           "separate things on the same day.")  # fmt: skip
        if len(entries) > 40:
            run.limit(f"The table has all {len(entries)} steps, and the text the first 40.")
        run.limit("Times come from the log sources. A wrong clock there changes the order.")
        run.suggest("Which users and computers are affected?",
                    "Which ATT&CK techniques are relevant?")  # fmt: skip

    def _steps(self, query: str, period: Period) -> list[tuple[datetime, int, str, Any]]:
        """Events in five minutes that say the same are one step."""
        time_range = TimeRange(start=period.start, end=period.end)
        where, params = self.s.logs.where(query, time_range)
        columns = ("event_id", "source_name", "source_type", "action", "outcome", "severity",
                   "user", "host", "src_ip", "dst_ip", "process", "message")  # fmt: skip
        firsts = ", ".join(f"argMin(e.{c}, e.timestamp) AS {c}" for c in columns)
        rows = self.s.logs.db.query(
            f"SELECT min(e.timestamp) AS timestamp, count() AS n, {firsts} "
            f"FROM {self.s.logs.table} WHERE {where} GROUP BY toStartOfFiveMinutes(e.timestamp), "
            "e.source_type, e.action, e.outcome, e.user, e.host "
            "ORDER BY max(toInt8(e.severity)) DESC, timestamp LIMIT 40", params,
        ).dicts()  # fmt: skip
        return [(r["timestamp"], int(r["n"]), event_ref(r).text, event_ref(r)) for r in rows]

    @staticmethod
    def _stages(alerts: list[Alert]) -> list[str]:
        known, order = techniques(), list(tactics())
        found = {known[m].tactics[0] for a in alerts for m in a.mitre if m in known}
        return [tactics()[t].lower() for t in sorted(found, key=order.index)]

    def _name_techniques(self, run: Run, alerts: list[Alert], ref: str = "") -> list[list[Any]]:
        known = techniques()
        seen: dict[str, list[Alert]] = defaultdict(list)
        for alert in alerts:
            for item in alert.mitre:
                if item in known:
                    seen[item].append(alert)
        rows = []
        for item, found in sorted(seen.items(), key=lambda x: -len(x[1])):
            names = ", ".join(tactics()[t] for t in known[item].tactics)
            rows.append([item, known[item].name, names, len(found),
                         listed(list(dict.fromkeys(a.rule_name for a in found)), 3)])  # fmt: skip
        if rows and len(alerts) == 1:
            run.fact("ATT&CK: " + "; ".join(f"{r[0]} {r[1]} ({r[2]})" for r in rows) + ".", ref)
        elif rows:
            table = run.add(Evidence(
                kind="table", title="ATT&CK techniques", rows=rows,
                columns=["id", "technique", "tactics", "alerts", "rules"],
                link="/detections", text=f"{len(rows)} techniques in {len(alerts)} alerts",
            ))  # fmt: skip
            run.fact("ATT&CK techniques: " + "; ".join(
                f"{r[0]} {r[1]}" for r in rows[:8]) + ".", table)  # fmt: skip
        return rows

    @tool("Name ATT&CK techniques",
          "The techniques of an alert, a case, a user or the open alerts, or what a technique "
          "means and which rules look for it.", "alerts:read")  # fmt: skip
    def attack_techniques(self, run: Run, a: TechniqueArgs) -> None:
        known = techniques()
        if a.techniques:
            rules = self.s.rules.all() if a.techniques else []
            for item in a.techniques:
                technique = known.get(item)
                if technique is None:
                    run.headline(f"{item} is not in the list of techniques that OriSOC uses.")
                    continue
                looking = [r for r in rules if item in r.mitre and r.is_enabled]
                alerts = sum(r.alerts_7d for r in looking)
                ref = run.add(Evidence(
                    kind="table", title=f"Rules for {item}", columns=["code", "rule", "severity",
                    "alerts in 7 days"], rows=[[r.code, r.name, r.severity, r.alerts_7d]
                    for r in looking[:30]], text=f"{len(looking)} enabled rules",
                    link="/detections",
                ))  # fmt: skip
                names = " and ".join(tactics()[t].lower() for t in technique.tactics)
                run.headline(f"{item} is {technique.name}, a technique for {names}.")
                run.fact(f"{counted(len(looking), 'enabled rule')} look for it, with "
                         f"{counted(alerts, 'alert')} in seven days.", ref)  # fmt: skip
                if not looking:
                    run.advise(f"No enabled rule covers {item}. Look for a rule or write one.", ref)
            return
        scope = self._scope(run, a)
        rows = self._name_techniques(run, scope.alerts)
        for item, name, tactic, _, names in rows[:10]:
            refs = [run.add(alert_evidence(x)) for x in scope.alerts if item in x.mitre][:4]
            run.fact(f"{item} {name} ({tactic}): found by {names}.", *refs)
        run.headline(f"{scope.title}: {counted(len(rows), 'ATT&CK technique')}."
                     if rows else f"{scope.title}: no alert names a technique.")  # fmt: skip
        if rows:
            run.hypothesis("The techniques come from the rules that fired. They say what the "
                           "activity looks like, and not that an attacker did it.")  # fmt: skip
        run.suggest("Is there lateral movement?", "Show the attack timeline")

    @tool("Look for a tactic",
          "Whether alerts and events show signs of an ATT&CK tactic, such as lateral-movement.",
          "alerts:read", "logs:read")  # fmt: skip
    def assess_tactic(self, run: Run, a: TacticArgs) -> None:
        from app.siem.hunts import TEMPLATES

        names, known = tactics(), techniques()
        key = a.tactic.strip().lower().replace(" ", "-").replace("_", "-")
        if key not in names:
            run.headline(f"{a.tactic} is not a tactic of ATT&CK.")
            return
        title = names[key]
        scope = self._scope(run, a)
        # What happened before or after the alerts belongs to the question.
        margin = timedelta(hours=12) if scope.alerts and (a.case or a.alert or a.alerts) else (
            timedelta())  # fmt: skip
        period = Period(start=scope.period.start - margin, end=scope.period.end + margin,
                        label=scope.period.label)  # fmt: skip
        fitting = [x for x in scope.alerts
                   if any(key in known[m].tactics for m in x.mitre if m in known)]  # fmt: skip
        for alert in fitting[:8]:
            ref = run.add(self._alert_with_events(alert, examples=2))
            run.fact(f"Alert for {title.lower()}: {alert.title} ({moment(alert.first_seen)}).", ref)
        limits = self._limits(run, scope, a)
        signs = _SIGNS.get(key) or tuple(
            (t.title, t.query, t.mitre[0], "host", "user", 1)
            for t in TEMPLATES
            if "..." not in t.query and any(key in known[m].tactics for m in t.mitre if m in known)
        )
        hits, empty = 0, []
        for label, query, technique, group, of, least in signs:
            found = self._spread(f"{query}{limits}", period, group, of, least)
            if not found:
                empty.append(label.lower())
                continue
            hits += 1
            ref = run.add(self.events(label, f"{query}{limits}", period))
            run.fact(f"{label} ({technique}): " + "; ".join(
                f"{v}, {n} different {_PLURAL.get(of, of)}" if least > 1 else f"{v} ({c:,})"
                for v, n, c in found[:5]) + ".", ref)  # fmt: skip
        strength = (
            "The data supports it" if fitting and hits
            else "It is possible" if fitting or hits else "The data shows no sign of it"
        )  # fmt: skip
        run.headline(f"{title}? {strength}: {counted(len(fitting), 'alert')} and {hits} of "
                     f"{len(signs)} patterns point to it ({scope.title.lower() if scope.alerts else
                      scope.title}).")  # fmt: skip
        if fitting or hits:
            run.hypothesis(
                f"This can be {title.lower()}. Administrators and management software "
                "cause the same patterns, so ask whether the work was planned."
            )
            run.advise("Compare the accounts and computers above with planned work, and check what "
                       "ran on the computers that were reached last.")  # fmt: skip
        else:
            run.hypothesis("No sign is not proof. A source that sends no logs shows nothing.")
        if empty:
            run.fact("Not found: " + "; ".join(empty) + ".")
        run.limit(f"The patterns cover {period.label}"
                  + (" and twelve hours around it." if margin else "."))  # fmt: skip
        run.subject.start, run.subject.end = scope.period.start, scope.period.end
        run.suggest("Show the attack timeline", "Which users and computers are affected?")

    @staticmethod
    def _limits(run: Run, scope: Scope, a: SubjectArgs) -> str:
        """Restricts the patterns to the users or computers of the subject."""
        if a.user:
            return f" {field_query('user', a.user)}"
        if a.host:
            return f" {field_query('host', a.host)}"
        if a.address:
            return f" {field_query('src_ip', a.address)}"
        return ""

    def _spread(
        self, query: str, period: Period, group: str, of: str, least: int
    ) -> list[tuple[str, int, int]]:
        where, params = self.s.logs.where(query, TimeRange(start=period.start, end=period.end))
        rows = self.s.logs.db.query(
            f"SELECT toString(e.{group}) AS g, uniqExact(e.{of}) AS n, count() AS c "
            f"FROM {self.s.logs.table} WHERE {where} AND g NOT IN ('', '0') GROUP BY g "
            "HAVING n >= {least:UInt32} ORDER BY n DESC, c DESC, g LIMIT 10",
            {**params, "least": least},
        ).rows
        return [(g, int(n), int(c)) for g, n, c in rows]

    # --- chains ---

    @staticmethod
    def _chain_evidence(chain: Any) -> Evidence:
        return Evidence(
            kind="chain", title=chain.title, link=f"/chains/{chain.id}",
            first_seen=chain.first_seen, last_seen=chain.last_seen, count=len(chain.alert_ids),
            text=f"score {chain.score}, {len(chain.alert_ids)} alerts",
            columns=["stage", "first seen", "techniques", "rules"],
            rows=[[s.title, moment(s.first_seen), ", ".join(s.techniques), ", ".join(s.rules)]
                  for s in chain.stages],
        )  # fmt: skip

    @tool("List attack chains", "Alerts that together look like one attack, stage by stage.",
          "alerts:read")  # fmt: skip
    def attack_chains(self, run: Run, a: Args) -> None:
        chains = self.s.chains.all("open", 10)
        run.headline(f"{counted(len(chains), 'open attack chain')}.")
        for chain in chains:
            ref = run.add(self._chain_evidence(chain))
            stages = ", then ".join(s.title.lower() for s in chain.stages)
            run.fact(f"{chain.title}, score {chain.score}: {stages} "
                     f"({span(chain.first_seen, chain.last_seen)}).", ref)  # fmt: skip
        if chains:
            run.subject.chain_id = chains[0].id
            run.subject.alert_ids = chains[0].alert_ids[:50]
            run.hypothesis("A chain means that alerts share values and go through the tactics of "
                           "ATT&CK. Whether one attacker did it has to be checked.")  # fmt: skip
            run.advise("Open a case from the chain with the highest score.")
            run.suggest("Show the attack timeline", "Which users and computers are affected?")
        else:
            run.fact("No group of alerts goes through three or more tactics.")


_PLURAL = {"host": "computers", "dst_ip": "addresses", "user": "accounts",
           "target_user": "accounts", "process": "programs", "file_path": "files"}  # fmt: skip


def _case_evidence(case: Case) -> Evidence:
    return Evidence(
        kind="case", title=f"Case #{case.number}: {case.title}", link=f"/cases/{case.id}",
        first_seen=case.created_at, last_seen=case.updated_at, count=case.alert_count,
        text=f"{case.severity}, {case.status}, {counted(case.alert_count, 'alert')}, risk "
             f"{case.risk_score}",
    )  # fmt: skip


def _long(length: timedelta) -> str:
    minutes = length.total_seconds() / 60
    if minutes < 1:
        return "less than a minute"
    if minutes < 120:
        return f"{minutes:.0f} minutes"
    return f"{minutes / 60:.1f} hours" if minutes < 2880 else f"{minutes / 1440:.1f} days"
