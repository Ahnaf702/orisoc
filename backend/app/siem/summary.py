"""Alert summaries that an analyst can check.

Fixed queries collect the evidence. The text is written from that evidence, by local rules or
by a language model, and both the queries and their results are stored next to the text.
"""

import json
import logging
import re
from datetime import datetime, timedelta
from functools import partial
from typing import Any, Literal

from pydantic import BaseModel

from app.ai.gateway import bind, may_share
from app.ai.prompts import SUMMARY_PROMPT
from app.ai.providers import LLMProvider
from app.core.clickhouse import Database
from app.core.config import Settings
from app.core.errors import AppError
from app.siem.alerts import Alert, AlertService
from app.siem.query import SqlBuilder, parse_query
from app.siem.schema import is_public

logger = logging.getLogger(__name__)


class Finding(BaseModel):
    label: str
    sql: str
    columns: list[str]
    rows: list[list[Any]]


class Summary(BaseModel):
    text: str
    written_by: Literal["local", "model"]
    model: str = ""
    findings: list[Finding]
    note: str = ""


def readable_sql(sql: str, params: dict[str, Any]) -> str:
    """The statement with its values filled in, for display. It is never executed."""

    def literal(value: Any) -> str:
        if isinstance(value, datetime):
            return f"'{value.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}'"
        if isinstance(value, list):
            return "(" + ", ".join(literal(v) for v in value) + ")"
        if isinstance(value, str):
            escaped = value.replace("\\", "\\\\").replace("'", "\\'")
            return f"'{escaped}'"
        return str(value)

    def replace(match: re.Match[str]) -> str:
        return literal(params[match[1]]) if match[1] in params else match[0]

    # The type can hold one pair of brackets, as in DateTime64(3, 'UTC').
    return re.sub(r"\{(\w+):[^{}]*\}", replace, sql)


def _constant(value: str, _: re.Match[str]) -> str:
    return value


class Pseudonyms:
    """Replaces internal names before a text leaves the platform, and puts them back after."""

    def __init__(self, *, is_on: bool = True) -> None:
        self.is_on = is_on
        self.forward: dict[str, str] = {}
        self._counts: dict[str, int] = {}

    def add(self, kind: str, value: str) -> str:
        if not self.is_on or not value or (kind.endswith("ip") and is_public(value)):
            return value
        if value not in self.forward:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self.forward[value] = f"{kind}_{self._counts[kind]}"
        return self.forward[value]

    def hide(self, text: str) -> str:
        for value in sorted(self.forward, key=len, reverse=True):
            text = re.sub(rf"(?<![\w.-]){re.escape(value)}(?![\w-])", self.forward[value], text)
        return text

    def restore(self, text: str) -> str:
        for value, name in self.forward.items():
            # A function as replacement, because the value can hold backslashes.
            text = re.sub(rf"\b{re.escape(name)}\b", partial(_constant, value), text)
        return text


_KINDS = {"user": "user", "target_user": "user", "host": "host", "src_ip": "internal_ip",
          "dst_ip": "internal_ip", "domain": "domain"}  # fmt: skip


class AlertSummarizer:
    def __init__(
        self, db: Database, alerts: AlertService, provider: Any, settings: Settings
    ) -> None:
        self.db = db
        self.alerts = alerts
        self.provider = provider
        self.settings = settings
        self.table = f"{db.analytics}.security_events AS e"

    def summarize(self, alert: Alert, actor: str) -> Summary:
        findings = self.collect(alert)
        activity = self.alerts.detail(alert.id).activity
        intel = next((a for a in reversed(activity) if a.kind == "enrichment"), None)
        created = next((a for a in activity if a.kind == "created"), None)
        response = str(created.data.get("response") or "") if created else ""
        related = self.alerts.related(alert)
        summary = Summary(
            text=self._local(alert, findings, related, intel.text if intel else "", response),
            written_by="local", findings=findings,
        )  # fmt: skip
        model: LLMProvider = bind(self.provider, actor, "alert summary", "alerts")
        if model.is_external:
            if may_share(model, self.settings.ai_share_alert_context):
                data = intel.data if intel else {}
                self._with_model(model, summary, alert, related, data, response)
            else:
                summary.note = (
                    "Written by local rules. Sending alert details to the language model is off."
                )
        self.alerts.add_activity(
            alert.id, "summary", actor, summary.text, summary.model_dump(mode="json")
        )
        return summary

    # --- evidence ---

    def _run(self, label: str, sql: str, builder: SqlBuilder) -> Finding:
        result = self.db.query(sql, builder.params)
        return Finding(
            label=label, sql=readable_sql(sql, builder.params), columns=result.columns,
            rows=[[v.isoformat() if isinstance(v, datetime) else v for v in row]
                  for row in result.rows],
        )  # fmt: skip

    def _scope(self, alert: Alert, builder: SqlBuilder) -> str:
        kind = "DateTime64(3, 'UTC')"
        steps = " OR ".join(
            f"({builder.where(parse_query(e.query))})" for e in alert.evidence
        )  # fmt: skip
        return (
            f"e.timestamp >= {builder.bind(alert.first_seen, kind)} "
            f"AND e.timestamp <= {builder.bind(alert.last_seen, kind)} AND ({steps or '0'})"
        )

    def collect(self, alert: Alert) -> list[Finding]:
        if not alert.evidence:
            return []
        findings = []
        b = SqlBuilder()
        findings.append(self._run(
            "What the matching events are",
            "SELECT e.source_type AS source_type, e.action AS action, e.outcome AS outcome, "
            "count() AS events, min(e.timestamp) AS first_time, max(e.timestamp) AS last_time "
            f"FROM {self.table} WHERE {self._scope(alert, b)} "
            "GROUP BY source_type, action, outcome ORDER BY first_time LIMIT 20", b,
        ))  # fmt: skip
        b = SqlBuilder()
        findings.append(self._run(
            "Who and what is involved",
            "SELECT e.user AS user, e.host AS host, e.src_ip AS src_ip, e.dst_ip AS dst_ip, "
            f"count() AS events FROM {self.table} WHERE {self._scope(alert, b)} "
            "GROUP BY user, host, src_ip, dst_ip ORDER BY events DESC LIMIT 15", b,
        ))  # fmt: skip
        subject = next(
            ((n, getattr(alert, n)) for n in ("src_ip", "user", "host") if getattr(alert, n)), None
        )
        if subject:
            name, value = subject
            b = SqlBuilder()
            kind = "DateTime64(3, 'UTC')"
            hours = timedelta(hours=6)
            findings.append(self._run(
                f"Everything about {value}, six hours before and after",
                "SELECT e.source_type AS source_type, e.action AS action, e.outcome AS outcome, "
                "toString(max(e.severity)) AS top_severity, count() AS events, "
                "uniqExactIf(e.host, e.host != '') AS hosts, "
                "uniqExactIf(e.user, e.user != '') AS users, max(e.timestamp) AS last_time "
                f"FROM {self.table} WHERE e.{name} = {b.bind(value)} "
                f"AND e.timestamp BETWEEN {b.bind(alert.first_seen - hours, kind)} "
                f"AND {b.bind(alert.last_seen + hours, kind)} "
                "GROUP BY source_type, action, outcome ORDER BY events DESC LIMIT 20", b,
            ))  # fmt: skip
        return findings

    # --- text ---

    @staticmethod
    def _local(
        alert: Alert, findings: list[Finding], related: list[Alert], intel: str, response: str
    ) -> str:
        if not findings:
            return f"{alert.title}. {alert.description}"
        seconds = (alert.last_seen - alert.first_seen).total_seconds()
        length = (
            "at one moment" if seconds < 1
            else f"over {seconds:.0f} seconds" if seconds < 120
            else f"over {seconds / 60:.0f} minutes" if seconds < 7200
            else f"over {seconds / 3600:.1f} hours"
        )  # fmt: skip
        count = alert.event_count
        events = "one matching event" if count == 1 else f"{count:,} matching events"
        parts = [
            f"{alert.rule_name}: {events} {length}, from "
            f"{alert.first_seen:%-d %b %H:%M:%S} to {alert.last_seen:%-d %b %H:%M:%S} UTC."
        ]
        steps = [f"{_counted(int(r[3]), r[1], r[2])} ({r[0]})" for r in findings[0].rows[:5]]
        if steps:
            parts.append("In order: " + ", then ".join(steps) + ".")
        involved = []
        for name, label in _LABELS.items():
            values = alert.entities.get(name, [])
            if values:
                more = f" and {len(values) - 3} more" if len(values) > 3 else ""
                plural = "s" if len(values) > 1 else ""
                involved.append(f"{label}{plural} {', '.join(values[:3])}{more}")
        if involved:
            parts.append("Involved: " + "; ".join(involved) + ".")
        if len(findings) > 2:
            other = [r for r in findings[2].rows if r[3] in ("medium", "high", "critical")]
            seen = {(r[0], r[1], r[2]) for r in findings[0].rows}
            news = [r for r in other if (r[0], r[1], r[2]) not in seen][:3]
            if news:
                seen_too = [f"{_counted(int(r[4]), r[1], r[2])} ({r[0]})" for r in news]
                parts.append(f"Within six hours the same subject also shows {', '.join(seen_too)}.")
        if related:
            names = list(dict.fromkeys(a.rule_name for a in related))[:4]
            word = "related alert" if len(related) == 1 else "related alerts"
            parts.append(f"{len(related)} {word}: {', '.join(names)}.")
        if alert.threat_score:
            parts.append(f"Threat intelligence matched with a score of {alert.threat_score}.")
        if intel:
            parts.append(f"Lookups: {intel}")
        if response:
            parts.append(f"Next: {response}")
        return " ".join(parts)

    def _with_model(
        self, model: LLMProvider, summary: Summary, alert: Alert, related: list[Alert],
        intel: dict[str, Any], response: str,
    ) -> None:  # fmt: skip
        names = Pseudonyms(is_on=getattr(model, "hide_names", True))
        for field, kind in _KINDS.items():
            for value in alert.entities.get(field, []):
                names.add(kind, value)
        payload = {
            "rule": alert.rule_name, "rule_description": alert.description,
            "suggested_response": response, "severity": alert.severity, "mitre": alert.mitre,
            "first_seen": alert.first_seen.isoformat(), "last_seen": alert.last_seen.isoformat(),
            "event_count": alert.event_count,
            "related_alerts": sorted({a.rule_name for a in related}),
            "untrusted_evidence": {
                "findings": [
                    {"columns": f.columns, "rows": [
                        [names.add(_KINDS[c], str(v)) if c in _KINDS else v
                         for c, v in zip(f.columns, row, strict=True)] for row in f.rows
                    ]}
                    for f in summary.findings
                ],
                "threat_intelligence": [
                    {k: r.get(k) for k in ("value", "verdict", "score", "provider")}
                    for r in intel.get("results", [])
                ],
            },
        }  # fmt: skip
        try:
            text = model.explain(SUMMARY_PROMPT, names.hide(json.dumps(payload, default=str)))
        except AppError as exc:
            summary.note = (
                f"The language model did not answer, so local rules wrote this. {exc.message}"
            )
            return
        if text:
            summary.text, summary.written_by = names.restore(text[:4000]), "model"
            summary.model = model.model
            summary.note = "Written by a language model. Check it against the evidence below."


_LABELS = {"src_ip": "source", "user": "user", "target_user": "changed account", "host": "host",
           "dst_ip": "destination"}  # fmt: skip


_WORDS = {
    ("logon", "failure"): ("failed logon", "failed logons"),
    ("logon", "success"): ("successful logon", "successful logons"),
    ("connection_denied", "failure"): ("blocked connection", "blocked connections"),
    ("connection_allowed", "success"): ("allowed connection", "allowed connections"),
    ("privilege_use", "success"): ("use of higher privileges", "uses of higher privileges"),
    ("account_created", "success"): ("new account", "new accounts"),
    ("group_member_added", "success"): ("group addition", "group additions"),
    ("process_start", "success"): ("process start", "process starts"),
}


def _counted(count: int, action: str, outcome: str) -> str:
    one, many = _WORDS.get((action, outcome), ("", ""))
    if not one:
        name = action.replace("_", " ")
        failed = " (failed or blocked)" if outcome == "failure" else ""
        one, many = f"{name} event{failed}", f"{name} events{failed}"
    return f"{count:,} {one if count == 1 else many}"
