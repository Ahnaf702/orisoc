"""Analysis of cases, accounts, computers and indicators.

Every statement is one of three kinds, and they are never mixed:
  observations     counted in the database, each with the ids and times of events
  hypotheses       what it may mean. Nobody has verified them.
  recommendations  what a person could do next. Nothing here starts an action.
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, ValidationError

from app.ai.gateway import bind, may_share
from app.ai.prompts import CASE_PROMPT
from app.ai.providers import LLMProvider
from app.core.config import Settings
from app.core.errors import AppError, BadRequestError
from app.siem.alerts import Alert, AlertService, counted
from app.siem.assets import AssetService
from app.siem.behavior import BehaviorService
from app.siem.cases import CaseService
from app.siem.intel import IntelService, classify_value
from app.siem.logs import LogSearchService
from app.siem.query import SqlBuilder, field_query, parse_query
from app.siem.rulebook import Technique, tactics, techniques
from app.siem.summary import Pseudonyms

logger = logging.getLogger("investigation")
MAX_OBSERVATIONS = 40


class Observation(BaseModel):
    text: str
    at: datetime | None = None
    events: list[str] = []  # ids, so that anybody can open them
    query: str = ""


class Analysis(BaseModel):
    subject: str
    observations: list[Observation]
    hypotheses: list[str]
    recommendations: list[str]
    limits: list[str]
    written_by: Literal["local", "model"] = "local"
    model: str = ""
    note: str = ""


class _ModelObservation(BaseModel):
    text: str = Field(max_length=600)
    refs: list[str] = Field(min_length=1, max_length=30)


class _ModelAnalysis(BaseModel):
    observations: list[_ModelObservation] = Field(max_length=MAX_OBSERVATIONS)
    hypotheses: list[str] = Field(max_length=8)
    recommendations: list[str] = Field(max_length=10)


class Investigator:
    def __init__(
        self, logs: LogSearchService, alerts: AlertService, cases: CaseService,
        assets: AssetService, behavior: BehaviorService, intel: IntelService,
        provider: Any, settings: Settings,
    ) -> None:  # fmt: skip
        self.db = logs.db
        self.alerts = alerts
        self.cases = cases
        self.assets = assets
        self.behavior = behavior
        self.intel = intel
        self.provider = provider
        self.settings = settings

    # --- evidence ---

    def _events(self, query: str, start: datetime, end: datetime, limit: int = 3) -> Observation:
        """How many events a search finds, with the ids of the first and the last ones."""
        sql = SqlBuilder()
        kind = "DateTime64(3, 'UTC')"
        where = (
            f"e.timestamp >= {sql.bind(start, kind)} AND e.timestamp <= {sql.bind(end, kind)} "
            f"AND {sql.where(parse_query(query))}"
        )
        row = self.db.query(
            f"SELECT count(), min(e.timestamp), max(e.timestamp), "
            f"arraySlice(arraySort(x -> x.1, groupArray(1000)((e.timestamp, e.event_id))), 1, "
            f"{limit}), argMax(e.event_id, e.timestamp) "
            f"FROM {self.db.analytics}.security_events AS e WHERE {where}", sql.params,
        ).rows[0]  # fmt: skip
        if not row[0]:
            return Observation(text="No events are left. Their retention period has passed.",
                               query=query)  # fmt: skip
        ids = list(dict.fromkeys([*(str(i) for _, i in row[3]), str(row[4])]))
        count, first, last = int(row[0]), row[1], row[2]
        span = f"at {_time(first)}" if count == 1 or first == last else (
            f"from {_time(first)} to {_time(last)}")  # fmt: skip
        return Observation(text=f"{count:,} {'event' if count == 1 else 'events'} {span}",
                           at=first, events=ids, query=query)  # fmt: skip

    def _of_alerts(self, alerts: list[Alert]) -> list[Observation]:
        found = []
        for alert in alerts:
            for evidence in alert.evidence[:3]:
                seen = self._events(evidence.query, evidence.start, evidence.end)
                step = f", {evidence.label.lower()}" if len(alert.evidence) > 1 else ""
                seen.text = f"{alert.title}{step}: {seen.text}"
                seen.at = seen.at or alert.first_seen
                found.append(seen)
        found.sort(key=lambda o: o.at or datetime.min.replace(tzinfo=UTC))
        return found[:MAX_OBSERVATIONS]

    # --- subjects ---

    def of_alerts(self, subject: str, alerts: list[Alert]) -> Analysis:
        """The same analysis by fixed rules, without a record of it."""
        return self._analyze(subject, alerts)

    def case(self, case_id: UUID, actor: str) -> Analysis:
        case = self.cases.get(case_id)
        alerts = self.cases.alerts_of(case_id)
        analysis = self._analyze(f"Case #{case.number}: {case.title}", alerts, actor)
        text = f"Analysis with {counted(len(alerts), 'alert')}"
        self.cases.record(case_id, "analysis", actor, text, analysis.model_dump(mode="json"))
        return analysis

    def entity(
        self, kind: Literal["user", "host", "address"], value: str, days: int,
        start: datetime | None = None, end: datetime | None = None,
    ) -> Analysis:  # fmt: skip
        """What is known about an account, a computer or an address, in the last days or in a
        period. Unusual behavior is known for whole days."""
        value = value.strip().lower()
        if not value:
            raise BadRequestError("Name what you want to look at.")
        now = end or datetime.now(UTC)
        given = start is not None
        start = start or now - timedelta(days=days)
        name = {"user": "user", "host": "host", "address": "src_ip"}[kind]
        page = self.alerts.page(page_size=100, search=value, start=start, end=now)
        alerts = [a for a in page.alerts
                  if any(value in found for found in a.entities.values())]  # fmt: skip
        analysis = self._analyze(f"{kind.capitalize()} {value}", alerts)
        everything = self._events(field_query(name, value), start, now)
        everything.text = f"{'All events' if given else f'In {days} days'}: {everything.text}"
        analysis.observations.insert(0, everything)
        subject = f"action:logon outcome:failure {field_query(name, value)}"
        failed = self._events(subject, start, now)
        if failed.events:
            failed.text = f"Failed logons: {failed.text}"
            analysis.observations.insert(1, failed)
        for finding in self.behavior.anomalies(kind, value, days, limit=5):
            analysis.observations.append(Observation(
                text=f"Unusual on {finding['day']} (score {finding['score']}, confidence "
                     f"{finding['confidence']}%): {finding['explanation']}",
                at=finding["first_seen"], query=finding["query"],
            ))  # fmt: skip
        asset = self.assets.for_entity(value if kind == "host" else "", value)
        if kind != "user" and asset:
            full = self.assets.get(asset["id"])
            owner = f"belongs to {full.owner}" if full.owner else "has no owner"
            analysis.observations.append(Observation(
                text=f"The asset {full.name} {owner}. Its risk is {full.risk_score}: "
                     + ("; ".join(full.risk_reasons) or "nothing adds to it") + "."
            ))  # fmt: skip
            if not full.is_confirmed:
                analysis.recommendations.append(f"Find out who owns {full.name}, and confirm it.")
        if not alerts:
            analysis.hypotheses.append(
                "No alert names it. That can mean that nothing happened, or that no rule or log "
                "source covers what happened."
            )
        return analysis

    def indicator(self, value: str, days: int = 30) -> Analysis:
        """What services and the own events know about an address, domain, URL or hash."""
        classified = classify_value(value)
        if classified is None:
            raise BadRequestError("This is not an address, a domain, a URL or a file hash.")
        kind, value = classified
        results, errors = self.intel.lookup(value)
        now = datetime.now(UTC)
        observations = [
            Observation(text=f"{r.provider} says {r.verdict}, score {r.score}"
                             f"{f': {r.summary}' if r.summary else ''}", at=r.looked_up)
            for r in results
        ]  # fmt: skip
        columns = {"ip": ("src_ip", "dst_ip"), "domain": ("domain",), "url": ("url",),
                   "hash": ("file_hash",)}[kind]  # fmt: skip
        sightings = 0
        for column in columns:
            seen = self._events(field_query(column, value), now - timedelta(days=days), now)
            if seen.events:
                sightings += 1
                seen.text = f"Seen here as {column}: {seen.text}"
                observations.append(seen)
        if not sightings:
            observations.append(Observation(text=f"Not seen in the events of {days} days."))
        bad = [r for r in results if r.verdict in ("malicious", "suspicious")]
        steps = []
        if bad and sightings:
            steps = ["Find the computers and users behind these events.",
                     "Open a case, and think about blocking the value."]  # fmt: skip
        elif bad:
            steps = ["Add it to the indicators, so that a future event raises an alert."]
        return Analysis(
            subject=value, observations=observations, recommendations=steps,
            hypotheses=["Several services name it, which makes a mistake less likely."]
            if len({r.provider for r in bad}) > 1 else [],
            limits=[*errors, "An unknown value is not a safe value."],
        )  # fmt: skip

    # --- text ---

    def _analyze(self, subject: str, alerts: list[Alert], actor: str = "") -> Analysis:
        """With an actor, a language model may write the text."""
        analysis = Analysis(
            subject=subject, observations=self._of_alerts(alerts),
            hypotheses=self._hypotheses(alerts), recommendations=self._advice(alerts),
            limits=[
                "Only events that reached OriSOC and are still stored are counted.",
                "Hypotheses come from the ATT&CK techniques of the rules, not from proof.",
            ],
        )  # fmt: skip
        model: LLMProvider = bind(self.provider, actor, "case analysis", "alerts")
        if actor and alerts and model.is_external:
            if may_share(model, self.settings.ai_share_alert_context):
                self._with_model(model, analysis, alerts)
            else:
                analysis.note = (
                    "Written by local rules. Sending alert details to the language model is off."
                )
        return analysis

    @staticmethod
    def _hypotheses(alerts: list[Alert]) -> list[str]:
        known, order = techniques(), list(tactics())
        stages: dict[str, list[Technique]] = {}
        for alert in alerts:
            for item in alert.mitre:
                if technique := known.get(item):
                    # The latest tactic of a technique says most about how far somebody got.
                    stages.setdefault(technique.tactics[0], []).append(technique)
        found = sorted(stages, key=order.index)
        result = []
        if len(found) >= 3:
            names = ", ".join(tactics()[t].lower() for t in found)
            result.append(
                f"These alerts may be one attack that went through {names}. Alerts about the same "
                "user, computer or address in this order would support it."
            )
        if any({t[:5] for t in a.mitre} >= {"T1110", "T1078"} for a in alerts):
            result.append(
                "Somebody may have guessed the password, and may be using the account now. What "
                "the account did after the logon would show whether."
            )
        shared = _shared(alerts)
        if shared and len(alerts) > 1:
            result.append(
                f"{shared} connects {len(alerts)} alerts, so it may be where the activity started "
                "or the account that was taken over."
            )
        if "credential-access" in stages and "lateral-movement" in stages:
            result.append(
                "Stolen credentials may have been used on other computers. Logons of the same "
                "users on new computers would confirm it."
            )
        if "exfiltration" in stages:
            result.append("Data may have left the network. The destinations would show whether.")
        if alerts and not result:
            result.append("A harmless cause is possible. The rule lists the usual ones.")
        return result

    def _advice(self, alerts: list[Alert]) -> list[str]:
        """The advice of the rules, for the most serious alerts first."""
        steps: list[str] = []
        for alert in sorted(alerts, key=lambda a: a.risk_score, reverse=True)[:8]:
            activity = self.alerts.detail(alert.id).activity
            created = next((a for a in activity if a.kind == "created"), None)
            data = created.data if created else {}
            steps += [str(data[k]) for k in ("investigation", "response") if data.get(k)]
        return list(dict.fromkeys(steps))[:10]

    def _with_model(self, model: LLMProvider, analysis: Analysis, alerts: list[Alert]) -> None:
        names = Pseudonyms(is_on=getattr(model, "hide_names", True))
        kinds = {"user": "user", "target_user": "user", "host": "host", "src_ip": "internal_ip",
                 "dst_ip": "internal_ip", "domain": "domain"}  # fmt: skip
        for alert in alerts:
            for field, kind in kinds.items():
                for value in alert.entities.get(field, []):
                    names.add(kind, value)
        refs = {f"e{i}": o for i, o in enumerate(analysis.observations, start=1)}
        payload = {
            "techniques": sorted({m for a in alerts for m in a.mitre}),
            "local_hypotheses": analysis.hypotheses,
            "advice_of_the_rules": analysis.recommendations,
            "untrusted_evidence": [{"ref": ref, "text": o.text} for ref, o in refs.items()],
        }  # fmt: skip
        try:
            text = names.hide(json.dumps(payload, default=str))
            reply = model.explain(CASE_PROMPT, text)
            parsed = _ModelAnalysis.model_validate(_json_object(reply))
        except (AppError, ValidationError, ValueError) as exc:
            logger.warning("analysis_model_failed", extra={"error": type(exc).__name__})
            analysis.note = "The language model gave no usable answer, so local rules wrote this."
            return
        observations = []
        for item in parsed.observations:
            sources = [refs[r] for r in item.refs if r in refs]
            if not sources:
                continue  # a statement without evidence is not an observation
            observations.append(Observation(
                text=names.restore(item.text), at=sources[0].at, query=sources[0].query,
                events=list(dict.fromkeys(e for s in sources for e in s.events)),
            ))  # fmt: skip
        if not observations:
            analysis.note = "The language model named no evidence, so local rules wrote this."
            return
        dropped = len(parsed.observations) - len(observations)
        analysis.observations = observations
        analysis.hypotheses = [names.restore(h) for h in parsed.hypotheses]
        analysis.recommendations = [names.restore(r) for r in parsed.recommendations]
        analysis.written_by, analysis.model = "model", model.model
        analysis.note = "Written by a language model. Open the events to check it." + (
            f" {dropped} statements without evidence were removed." if dropped else ""
        )


def _json_object(text: str) -> Any:
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object")
    return json.loads(text[start : end + 1])


def _shared(alerts: list[Alert]) -> str:
    """The user, host or address that most alerts have in common."""
    counts: dict[str, int] = {}
    for alert in alerts:
        for value in {alert.user, alert.host, alert.src_ip} - {""}:
            counts[value] = counts.get(value, 0) + 1
    best = max(counts, key=lambda v: counts[v], default="")
    return best if best and counts[best] > 1 else ""


def _time(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%d %b %H:%M:%S UTC")
