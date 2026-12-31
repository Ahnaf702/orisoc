"""Tools about the whole: posture, briefings, risky accounts, assets, rules and log sources."""

from typing import Literal

from pydantic import Field

from app.ai.soc.model import Evidence, Period
from app.ai.soc.run import Run, tool
from app.ai.soc.tools import Args, Base, alert_evidence, listed, moment
from app.services.semantic import TimeRange
from app.siem.alerts import counted
from app.siem.detections import in_words, required_fields
from app.siem.rulebook import coverage, tactics, techniques
from app.siem.soc import Figure


class RiskArgs(Args):
    kind: Literal["", "user", "host", "address"] = ""
    hours: float = Field(default=168, gt=0, le=24 * 60)


class AssetArgs(Args):
    name: str = Field(default="", max_length=255, description="name or address of one asset")
    cve: str = Field(default="", max_length=60, description="a vulnerability, such as CVE-2024-1")


class RuleArgs(Args):
    rule: str = Field(max_length=200, description="code such as ORI-AUTH-001, or words of the name")


class CoverageArgs(Args):
    tactic: str = Field(default="", max_length=40)


class GuideArgs(Args):
    topic: str = Field(max_length=300, description="what the document should be about")


class OverviewTools(Base):
    @tool("Search runbooks", "Finds approved runbooks, procedures, policies and lessons of the "
          "organization.", "cases:read")  # fmt: skip
    def search_documents(self, run: Run, a: GuideArgs) -> None:
        found = self.s.documents.search(a.topic, run.permissions)
        for item in found:
            ref = run.add(Evidence(
                kind="document", title=item.title, text=item.text[:1500], needs=item.needs,
                link=f"/knowledge?id={item.id}", last_seen=item.updated_at,
            ))  # fmt: skip
            run.fact(f"The {item.kind} \u201c{item.title}\u201d, revision {item.revision} of "
                     f"{item.owner}, covers this.", ref)  # fmt: skip
        if found:
            run.headline(f"{len(found)} approved documents fit: "
                         f"{', '.join(i.title for i in found[:3])}.")  # fmt: skip
            run.limit("Documents describe what people should do. Nothing in them was carried out.")
        else:
            run.headline("No approved document fits.")
            run.limit("Drafts, expired documents and documents that you may not read are left "
                      "out.")  # fmt: skip

    @tool("Assess the posture", "One figure for the state of security, with its reasons.",
          "soc:read")  # fmt: skip
    def posture(self, run: Run, a: Args) -> None:
        state = self.s.posture()
        ref = run.add(Evidence(
            kind="table", title="Security posture", columns=["points", "reason"],
            rows=[[r.points, r.text] for r in state.reasons], link="/security",
            text=f"{state.score} of 100",
        ))  # fmt: skip
        run.headline(f"The posture is {state.score} of 100.")
        for reason in state.reasons:
            run.fact(f"{reason.text[:1].upper() + reason.text[1:]} ({reason.points} points).", ref)
        if not state.reasons:
            run.fact("Nothing that is open now lowers the figure.", ref)
        for reason in sorted(state.reasons, key=lambda r: r.points)[:3]:
            run.advise(_FIX.get(reason.link.split("?")[0], "Work on this first.")
                       .format(reason=reason.text), ref)  # fmt: skip
        self._gaps(run)
        run.limit("The figure is a guide for the order of work. It knows nothing about systems "
                  "that send no logs.")  # fmt: skip
        run.suggest("Which assets have the highest risk?", "Which log sources are silent or "
                    "failing?", "Which open alerts are critical?")  # fmt: skip

    def _gaps(self, run: Run) -> None:
        rules = [r for r in self.s.rules.all() if r.is_enabled]
        covered = coverage(rules)
        seen = {t["id"] for items in covered.values() for t in items if t["rules"]}
        ref = run.add(Evidence(
            kind="table", title="Coverage of ATT&CK", link="/detections",
            columns=["tactic", "techniques with rules", "techniques in the list"],
            rows=[[tactics()[k], sum(1 for t in v if t["rules"]), len(v)]
                  for k, v in covered.items()], text=f"{len(rules)} enabled rules",
        ))  # fmt: skip
        run.fact(
            f"{len(rules)} enabled rules look for {len(seen)} different ATT&CK techniques.", ref
        )
        run.limit("OriSOC lists the techniques that its rules use. ATT&CK has more of them.")

    @tool("Write a briefing",
          "Events, alerts, cases, response times and the most serious points of a period, for "
          "managers.", "soc:read", "alerts:read")  # fmt: skip
    def briefing(self, run: Run, a: Args) -> None:
        period = a.period(run.now)
        report = self.s.soc.report(TimeRange(start=period.start, end=period.end))
        figures = report.figures
        ref = run.add(Evidence(
            kind="table", title=f"Figures of {period.label}", link="/report",
            columns=["figure", "now", "before", "change in percent"],
            rows=[[k.replace("_", " "), f.value, f.previous, f.change_percent]
                  for k, f in figures.items()], text="Compared with the period before",
        ))  # fmt: skip
        alerts = figures.get("alerts", Figure(value=0, previous=0, change_percent=None))
        severe = {s: report.alerts_by_severity.get(s, 0) for s in ("critical", "high")}
        run.headline(
            f"{period.label[:1].upper() + period.label[1:]}: {alerts.value:,.0f} alerts, "
            f"{severe['critical']} of them critical and {severe['high']} high."
        )
        events = figures.get("events")
        if events:
            run.fact(f"{events.value:,.0f} events were analyzed{_change(events)}.", ref)
        run.fact(f"{alerts.value:,.0f} alerts were raised{_change(alerts)}.", ref)
        worst = self.s.alerts.page(page_size=5, sort="risk", start=period.start, end=period.end,
                                   status=["new", "investigating"])  # fmt: skip
        for alert in worst.alerts:
            alert_ref = run.add(alert_evidence(alert))
            run.fact(f"Open and {alert.severity}: {alert.title} ({moment(alert.last_seen)}).",
                     alert_ref)  # fmt: skip
        run.subject.alert_ids = [x.id for x in worst.alerts]
        open_cases = self.s.cases.open_by_severity()
        run.fact(f"{sum(open_cases.values())} cases are open"
                 + (": " + ", ".join(f"{n} {s}" for s, n in open_cases.items()) if open_cases
                    else "") + ".", ref)  # fmt: skip
        if report.minutes_to_acknowledge is not None:
            run.fact(f"It took {report.minutes_to_acknowledge:,.0f} minutes on average until "
                     "somebody looked at an alert.", ref)  # fmt: skip
        if report.techniques:
            known = techniques()
            run.fact("Most frequent techniques: " + ", ".join(
                f"{t.name} {known[t.name].name} ({t.count})" for t in report.techniques[:4]
                if t.name in known) + ".", ref)  # fmt: skip
        if report.hosts:
            run.fact("Computers in most alerts: " + ", ".join(
                f"{h.name} ({h.count})" for h in report.hosts[:5]) + ".", ref)  # fmt: skip
            run.know("host", *(h.name for h in report.hosts))
            run.know("user", *(u.name for u in report.users))
        state = self.s.posture()
        run.fact(f"The posture is {state.score} of 100"
                 + (f", mainly because of {state.reasons[0].text}." if state.reasons else "."),
                 ref)  # fmt: skip
        if severe["critical"] or severe["high"]:
            run.advise("Handle the open critical and high alerts first, and assign each to a "
                       "person.")  # fmt: skip
        for reason in sorted(state.reasons, key=lambda r: r.points)[:2]:
            run.advise(_FIX.get(reason.link.split("?")[0], "Work on this: {reason}.")
                       .format(reason=reason.text))  # fmt: skip
        run.limit("The figures count what OriSOC received. The reports page has the full report "
                  "as a PDF.")  # fmt: skip
        run.suggest("What is the security posture?", "Which users are risky?")

    @tool("Find risky users and computers",
          "Accounts, computers and addresses with unusual behavior, with the reasons.",
          "behavior:read")  # fmt: skip
    def risky_entities(self, run: Run, a: RiskArgs) -> None:
        days = max(1, round((run.now - a.period(run.now).start).total_seconds() / 86_400))
        found = [e for e in self.s.behavior.entities(a.kind, days, 20) if e["score"] > 0]
        noun = {"user": "accounts", "host": "computers", "address": "addresses"}.get(
            a.kind, "accounts, computers and addresses"
        )
        ref = run.add(Evidence(
            kind="table", title="Risk by behavior", link="/behavior", text=f"{days} days",
            columns=["kind", "name", "score", "day", "reasons"],
            rows=[[e["kind"], e["entity"], e["score"], str(e["day"]), "; ".join(e["reasons"])]
                  for e in found],
        ))  # fmt: skip
        what = noun if len(found) > 1 else _ONE.get(a.kind, "account, computer or address")
        run.headline(f"Unusual behavior in {days} days: {len(found)} {what}."
                     if found else f"No unusual behavior of {noun} in {days} days.")  # fmt: skip
        for entry in found[:8]:
            run.fact(
                f"{entry['entity']} has a score of {entry['score']}: "
                f"{'; '.join(map(_finding, entry['reasons'][:2])) or 'no reason was stored'}.",
                ref,
            )
            run.know({"address": "ip"}.get(entry["kind"], entry["kind"]), entry["entity"])
        for finding in self.s.behavior.anomalies(a.kind, "", days, 5):
            seen = run.add(Evidence(
                kind="events", title=f"Unusual: {finding['entity']}", query=finding["query"],
                text=finding["explanation"], first_seen=finding["first_seen"],
                last_seen=finding["last_seen"], start=finding["first_seen"],
                end=finding["last_seen"],
            ))  # fmt: skip
            run.fact(f"{finding['entity']}, {finding['day']}: {finding['explanation']}", seen)
        if found:
            run.hypothesis("Unusual is not the same as malicious. New duties, holidays and new "
                           "software cause the same findings.")  # fmt: skip
            first = found[0]
            run.suggest(f"Investigate {first['kind']} {first['entity']}")
        else:
            run.limit("The comparison needs at least a week of events for each account.")

    @tool("Assess assets",
          "The assets with the highest risk, or everything about one asset: owner, importance, "
          "vulnerabilities and alerts.", "assets:read")  # fmt: skip
    def assess_assets(self, run: Run, a: AssetArgs) -> None:
        if a.name:
            self._one_asset(run, a.name.strip().lower())
            return
        if a.cve:
            self._vulnerability(run, a.cve.strip().upper())
            return
        page = self.s.assets.page(page_size=100)
        ranked = sorted(page.assets, key=lambda x: -x.risk_score)[:15]
        ref = run.add(Evidence(
            kind="table", title="Assets by risk", link="/inventory",
            columns=["asset", "risk", "owner", "importance", "open vulnerabilities", "exploited"],
            rows=[[x.name, x.risk_score, x.owner or "nobody", x.criticality,
                   x.open_vulnerabilities, x.exploited] for x in ranked],
            text=f"{page.total} assets",
        ))  # fmt: skip
        run.know("host", *(x.name for x in ranked))
        run.headline(f"{ranked[0].name} has the highest risk of {page.total} assets."
                     if ranked else "The inventory has no assets yet.")  # fmt: skip
        for asset in ranked[:6]:
            run.fact(
                f"{asset.name}, risk {asset.risk_score}: "
                f"{'; '.join(map(_reason, asset.risk_reasons)) or 'nothing adds to it'}.",
                ref,
            )
        if attacked := [x.name for x in ranked if x.exploited]:
            run.advise(f"Patch {listed(attacked)} first: attackers use these vulnerabilities.", ref)
        if nobody := [x.name for x in ranked if not x.owner]:
            run.advise(f"Find an owner for {listed(nobody)}.", ref)
        run.limit(f"{page.unconfirmed} assets were found in logs and are not confirmed yet.")

    def _vulnerability(self, run: Run, cve: str) -> None:
        rows = self.s.assets.pg.all(
            "SELECT a.name, a.owner, a.criticality, v.cvss::float AS cvss, v.exploited, v.status "
            "FROM asset_vulnerabilities v JOIN assets a ON a.id = v.asset_id WHERE v.cve = %s "
            "ORDER BY v.status <> 'open', a.criticality DESC, a.name LIMIT 100", [cve],
        )  # fmt: skip
        waiting = [r["name"] for r in rows if r["status"] == "open"]
        ref = run.add(Evidence(
            kind="table", title=f"Assets with {cve}", link="/inventory",
            columns=["asset", "owner", "importance", "CVSS", "used by attackers", "state"],
            rows=[[r["name"], r["owner"] or "nobody", r["criticality"], r["cvss"],
                   "yes" if r["exploited"] else "no", r["status"]] for r in rows],
            text=counted(len(rows), "asset"),
        ))  # fmt: skip
        run.know("host", *waiting)
        run.headline(f"{cve} is open on {counted(len(waiting), 'asset')}.")
        if waiting:
            run.fact(f"Open on {listed(waiting, 10)}.", ref)
            run.advise(f"Patch {listed(waiting)}, the most important ones first.", ref)
        else:
            run.fact(f"No asset in the inventory has {cve} open.", ref)
        seen = self.events(f"Events that name {cve}", f'"{cve}"', a_month(run))
        if seen.count:
            run.fact(f"Events name {cve}: {seen.text}. Somebody may have tried to use it.",
                     run.add(seen))  # fmt: skip
        run.limit("Only vulnerabilities that a scanner or an import reported are known.")

    def _one_asset(self, run: Run, name: str) -> None:
        found = self.s.assets.for_entity(name, name)
        if found is None:
            run.headline(f"{name} is not in the asset inventory.")
            run.advise("Add it with an owner, or confirm it when discovery finds it.")
            return
        detail = self.s.assets.detail(found["id"])
        asset = detail["asset"]
        ref = run.add(Evidence(
            kind="asset", title=asset.name, link=f"/inventory/{asset.id}",
            first_seen=asset.first_seen, last_seen=asset.last_seen,
            text=f"{asset.kind}, risk {asset.risk_score}",
            columns=["vulnerability", "CVSS", "used by attackers", "state"],
            rows=[[v["cve"], v["cvss"], "yes" if v["exploited"] else "no", v["status"]]
                  for v in detail["vulnerabilities"][:20]],
        ))  # fmt: skip
        run.know("host", asset.name)
        run.headline(f"{asset.name} has a risk of {asset.risk_score} of 100.")
        run.fact(f"Owner: {asset.owner or 'nobody'}. Importance: {asset.criticality} of 4. "
                 f"Addresses: {listed([str(i) for i in asset.ip_addresses]) or 'none'}.",
                 ref)  # fmt: skip
        for reason in asset.risk_reasons:
            text = _reason(reason)
            run.fact(f"{text[:1].upper() + text[1:]}.", ref)
        if detail["used_by"]:
            run.fact(f"{listed([u['name'] for u in detail['used_by']])} depend on it.", ref)
        if asset.exploited:
            run.advise("Patch the vulnerabilities that attackers use.", ref)
        run.suggest(f"Investigate host {asset.name}")

    @tool("Explain a rule",
          "What a detection rule waits for, which fields it needs, its techniques and harmless "
          "causes.", "detections:read")  # fmt: skip
    def explain_rule(self, run: Run, a: RuleArgs) -> None:
        rules = self.s.rules.all()
        wanted = a.rule.strip().lower()
        chosen = [r for r in rules if wanted in (r.code.lower(), r.name.lower())]
        if not chosen:
            words = {w for w in wanted.replace("-", " ").split() if len(w) > 2}
            scored = [(sum(w in r.name.lower() for w in words), r) for r in rules]
            best = max((s for s, _ in scored), default=0)
            chosen = [r for s, r in scored if s == best and best] if best else []
        if not chosen:
            run.headline(f"No rule fits {a.rule}.")
            return
        if len(chosen) > 1:
            run.suggest(*(f"Explain the rule {r.code or r.name}" for r in chosen[1:4]))
        rule = chosen[0]
        ref = run.add(Evidence(
            kind="rule", title=f"{rule.code} {rule.name}".strip(), link="/detections",
            text=in_words(rule.logic),
        ))  # fmt: skip
        run.headline(f"{rule.name}: {rule.description or in_words(rule.logic)}")
        run.fact(f"It waits for: {in_words(rule.logic)}", ref)
        run.fact(f"Severity {rule.severity}, confidence {rule.confidence} percent, "
                 f"{'enabled' if rule.is_enabled else 'turned off'}, "
                 f"{counted(rule.alerts_7d, 'alert')} in seven days.", ref)  # fmt: skip
        run.fact(f"It needs these fields: {', '.join(required_fields(rule.logic))}"
                 + (f", from {', '.join(rule.sources)}" if rule.sources else "") + ".",
                 ref)  # fmt: skip
        known = techniques()
        if names := [f"{m} {known[m].name}" for m in rule.mitre if m in known]:
            run.fact(f"ATT&CK: {'; '.join(names)}.", ref)
        if rule.last_error:
            run.fact(f"The last run failed: {rule.last_error}", ref)
        if rule.false_positives:
            run.hypothesis(f"An alert can have a harmless cause: {rule.false_positives}", ref)
        run.advise(rule.investigation, ref)
        run.advise(rule.response, ref)

    @tool("Show the coverage", "Which ATT&CK techniques have enabled rules, and which have none.",
          "detections:read")  # fmt: skip
    def attack_coverage(self, run: Run, a: CoverageArgs) -> None:
        rules = [r for r in self.s.rules.all() if r.is_enabled]
        covered = coverage(rules)
        self._gaps(run)
        wanted = [a.tactic] if a.tactic in covered else list(covered)
        for key in wanted:
            missing = [f"{t['id']} {t['name']}" for t in covered[key] if not t["rules"]]
            if missing:
                run.fact(f"{tactics()[key]} without a rule: {listed(missing, 6)}.",
                         run.evidence[-1].ref)  # fmt: skip
        run.headline(f"{len(rules)} enabled rules cover "
                     f"{sum(1 for v in covered.values() if any(t['rules'] for t in v))} of "
                     f"{len(covered)} tactics.")  # fmt: skip
        run.limit("A rule can only find something when a log source sends the fields it needs.")

    @tool("Check log sources",
          "State of all integrations: what is silent, failing or not understood.",
          "sources:read")  # fmt: skip
    def log_sources(self, run: Run, a: Args) -> None:
        items = self.s.integrations()
        bad = [i for i in items if i.health in ("bad", "warning")]
        ref = run.add(Evidence(
            kind="source", title="Integrations", link="/integrations",
            columns=["name", "way", "state", "events in 24 hours", "not understood", "last data",
                     "error"],
            rows=[[i.name, i.way_title, i.state, i.events_24h, i.unparsed_24h,
                   moment(i.last_data) if i.last_data else "never", i.error] for i in
                  sorted(items, key=lambda i: (i.health != "bad", i.health != "warning", i.name))],
            text=f"{len(items)} integrations",
        ))  # fmt: skip
        run.headline(f"{len(items)} integrations are set up, and {len(bad)} need attention.")
        for item in bad[:10]:
            why = item.error or (
                "no events for longer than usual"
                if item.state == "silent"
                else f"{item.unparsed_24h:,} records were not understood"
            )
            run.fact(f"{item.name} ({item.way_title}) is {item.state}: {why}", ref)
        if not bad:
            run.fact("Every active integration works.", ref)
        for item in bad[:3]:
            run.advise(_REPAIR.get(item.error_kind or item.state, "Look at the page of {name}.")
                       .format(name=item.name), ref)  # fmt: skip


_FIX = {
    "/alerts": "Work through the {reason}.",
    "/inventory": "Patch or isolate: {reason}.",
    "/behavior": "Ask the owners about the {reason}.",
    "/sources": "Repair the connection: {reason}. Without its logs, attacks there stay unseen.",
    "/detections": "Repair the {reason}.",
}
_REPAIR = {
    "auth": "Enter the password or key of {name} again, and check its rights.",
    "network": "Check the address, the port and the firewall between OriSOC and {name}.",
    "api": "Check the address of {name}, and whether its API changed.",
    "data": "Look at records of {name} that were not understood, and choose another format.",
    "silent": "Check whether the device behind {name} still runs and still sends its logs.",
}


_ONE = {"user": "account", "host": "computer", "address": "address"}


def a_month(run: Run) -> Period:
    return Period.last(720, now=run.now)


def _finding(text: str) -> str:
    """Behavior analytics writes "94: 16 failed logons", with the score in front."""
    score, _, rest = text.partition(": ")
    return (rest if score.isdigit() and rest else text).rstrip(".")


def _reason(text: str) -> str:
    """ "+15 high importance" reads better as "high importance (+15)"."""
    points, _, rest = text.partition(" ")
    return f"{rest.rstrip('.')} ({points})" if points.startswith("+") and rest else text.rstrip(".")


def _change(figure: Figure) -> str:
    if figure.change_percent is None:
        return ""
    direction = "more" if figure.change_percent >= 0 else "fewer"
    return f", {abs(figure.change_percent):.0f}% {direction} than in the period before"
