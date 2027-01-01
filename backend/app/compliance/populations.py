"""Everything of one kind in a period, from which an auditor draws a sample.

Each item has an id that stays, a time, a line of text, a stratum and a weight for the risk. The
same period gives the same items as long as nothing was added or removed, and the sum over their ids
shows whether it did.
"""

import hashlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, ForbiddenError
from app.core.postgres import Postgres
from app.siem import assurance

MAX_ITEMS = assurance.MAX_ITEMS


@dataclass(frozen=True)
class Source:
    title: str
    kind: Literal["audit", "database", "events"]
    what: str
    about: str
    includes: str  # what is in it and what is not
    restricted: bool = False  # only with the right to read restricted referrals
    is_state: bool = False  # the present state instead of a period


def _sql(table: str, time: str, text: str, where: str = "true", stratum: str = "''", risk: str = "1",
         key: str = "id::text") -> str:  # fmt: skip
    return (f"SELECT {key} AS id, {time} AS at, {text} AS text, {stratum} AS stratum, ({risk})::int AS risk "
            f"FROM {table} WHERE ({where}) AND {time} >= %(a)s AND {time} < %(b)s ORDER BY {time}, 1 "
            f"LIMIT {MAX_ITEMS + 1}")  # fmt: skip


def _ch(
    table: str,
    key: str,
    time: str,
    text: str,
    where: str = "1",
    stratum: str = "''",
    risk: str = "1",
) -> str:
    kind = "DateTime64(3, 'UTC')"
    return (f"SELECT {key} AS id, {time} AS at, {text} AS text, {stratum} AS stratum, toInt32({risk}) AS risk "
            f"FROM {table} WHERE ({where}) AND {time} >= {{a:{kind}}} AND {time} < {{b:{kind}}} "
            f"ORDER BY {time}, 1 LIMIT {MAX_ITEMS + 1}")  # fmt: skip


_SEVERITY = (
    "CASE severity WHEN 'critical' THEN 8 WHEN 'high' THEN 4 WHEN 'medium' THEN 2 ELSE 1 END"
)
_CASE = "'#' || number || ' ' || severity || ': ' || title"
_ALERT = ("{app}.alerts AS a FINAL LEFT JOIN (SELECT alert_id, argMax(status, version) AS now, "
          "argMax(closed_at, version) AS ended, argMax(assignee, version) AS who FROM {app}.alert_state "
          "GROUP BY alert_id) AS s ON s.alert_id = a.id")  # fmt: skip
_PROTECTION = ("detection.delete,detection.update,source.delete,source.update,input.delete,auth.policy,silence.create,"
               "routing.create,routing.update,routing.delete,playbook.switch,parser.delete,audit.receiver")  # fmt: skip

_NEW: dict[str, Source] = {
    "accounts": Source("Accounts as they are now", "events", _ch(
        "{app}.users FINAL", "toString(id)", "created_at",
        "concat(email, ', ', role, ', ', if(is_active, 'active', 'off'))", stratum="role",
        risk="if(role IN ('viewer', 'auditor'), 1, 5)"),
        "Does somebody need it, and is the role right?",
        "All accounts of this tenant, also those that are off. Accounts of other systems are not here.", is_state=True),
    "refused": Source("Operations that were refused or failed", "events", _ch(
        "{app}.audit_log", "toString(event_id)", "ts",
        "concat(action, ' ', resource, ' by ', actor_email, ' (', toString(outcome), ')')",
        "outcome != 'success'", "action"), "Is there a pattern that nobody explained?",
        "Every record of the audit log that is not a success."),
    "provider_visits": Source("Visits of the provider and grants for them", "events", _ch(
        "{app}.audit_log", "toString(event_id)", "ts", "concat(action, ' ', resource, ' by ', actor_email)",
        "action LIKE 'oversight.%' OR JSONExtractString(details, 'from_tenant') != ''", "action"),
        "Was there a reason and a grant?", "Every action of an account of another tenant in this one, and every grant."),
    "tenants_changed": Source("Changes of tenants", "audit", "tenant.register,tenant.update", "Who asked for it?",
                              "Only the first tenant can change tenants, so the others have none."),
    "routing_changed": Source("Rules that drop, combine or forward events", "audit",
                              "routing.create,routing.update,routing.delete", "Who agreed that events may be dropped?",
                              "Every change since the audit log begins."),
    "protection_changed": Source("Monitoring that was changed or turned off", "audit", _PROTECTION,
                                 "Was it planned, and who was told?",
                                 "Changes of rules, sources, inputs, messages, playbooks and sign-in."),
    "settings_changed": Source("Changes of settings that have versions", "database", _sql(
        "config_history", "ts", "kind || ' ' || name || ', version ' || version || ': ' || change || ' by ' || actor",
        stratum="kind"), "Was the change agreed?",
        "Settings that keep their versions. Others are in the audit log."),
    "log_sources": Source("Log sources", "events", _ch(
        "{app}.log_sources FINAL", "toString(id)", "updated_at",
        "concat(name, ', ', parser, ', kept ', toString(retention_days), ' days, ', if(is_enabled, 'on', 'off'))",
        "NOT is_deleted", "toString(transport)"), "Is it in the inventory of systems?",
        "The sources of OriSOC. Systems that were never connected are missing here: compare with the inventory.",
        is_state=True),
    "source_problems": Source("Problems of log sources", "database", _sql(
        "source_problems", "since", "source_name || ', ' || kind || ' ' || subject || ', until ' || "
        "coalesce(to_char(resolved_at, 'YYYY-MM-DD HH24:MI'), 'now')", stratum="kind",
        key="md5(source_name || source_type || kind || subject || since)"),
        "How long, why, and was anything lost?", "Problems that OriSOC noticed."),
    "holds": Source("Legal holds", "database", _sql(
        "legal_holds", "created_at", "name || ', ' || reference || ', ' || status || ', ' || events || ' events'",
        stratum="status", risk="5"), "Is there an order, and is the number the same today?", "All holds, also released ones."),
    "archives": Source("Archives", "database", _sql(
        "evidence_archives", "created_at", "subject || ' at ' || target || ', ' || verdict", stratum="target"),
        "Can it be read, and is the sum right?", "Every archive that OriSOC wrote."),
    "handovers": Source("Handovers", "database", _sql(
        "handovers", "created_at", "from_person || ' to ' || to_person || ', accepted ' || "
        "coalesce(to_char(accepted_at, 'YYYY-MM-DD HH24:MI'), 'never')"), "Is open work missing?", "Handovers in OriSOC."),
    "alerts_closed": Source("Closed alerts", "events", _ch(
        _ALERT, "toString(a.id)", "s.ended", "concat(a.severity, ': ', a.title, ', ', s.now, ' by ', s.who)",
        "s.now IN ('resolved', 'false_positive')", "a.severity",
        "multiIf(a.severity = 'critical', 8, a.severity = 'high', 4, a.severity = 'medium', 2, 1)"),
        "Would you judge it the same way?", "Alerts that were closed in the period, whenever they began."),
    "alerts_serious": Source("Critical and high alerts", "events", _ch(
        _ALERT, "toString(a.id)", "a.created_at", "concat(a.severity, ': ', a.title, ', ', s.now)",
        "a.severity IN ('critical', 'high')", "a.severity", "if(a.severity = 'critical', 8, 4)"),
        "How long did it wait, and was somebody told?", "Alerts that began in the period."),
    "case_pauses": Source("Pauses of cases", "database", _sql(
        "case_pauses", "started_at", "reason || ', by ' || started_by || ', until ' || "
        "coalesce(to_char(ended_at, 'YYYY-MM-DD HH24:MI'), 'now')"), "Was the reason good?", "Every pause of the clock."),
    "cases_reopened": Source("Cases that were opened again", "database", _sql(
        "case_activity", "ts", "text || ' by ' || actor", "kind = 'status' AND text LIKE 'closed to %%'"),
        "Why was the first closure wrong?", "Changes of the status back to open."),
    "cases_serious": Source("Critical and high cases", "database", _sql(
        "cases", "created_at", _CASE, "severity IN ('critical', 'high')", "severity", _SEVERITY),
        "Were the steps taken in time?", "Cases that were opened in the period. Cases that you may not see are not counted."),
    "rules_off": Source("Rules that are off", "events", _ch(
        "{app}.detection_rules FINAL", "toString(id)", "updated_at",
        "concat(name, ', ', severity, ', off since ', toString(updated_at), ' by ', updated_by)",
        "NOT is_enabled AND NOT is_deleted", "severity"), "Who decided, and until when?",
        "Rules that are off now.", is_state=True),
    "notebooks": Source("Hunts", "database", _sql(
        "config_records", "created_at", "name || ' by ' || created_by", "kind = 'notebook' AND status <> 'deleted'"),
        "Is there a question, and what became of the result?", "Notebooks. Searches without one are in the history of searches."),
    "custody": Source("Entries of the chain of custody", "database", _sql(
        "custody_log", "ts", "subject || ': ' || step || ' by ' || actor", stratum="step"),
        "Is the story of each piece without a gap?", "Every entry of the chain."),
    "live_actions": Source("Live response actions", "database", _sql(
        "response_actions", "requested_at", "kind || ' ' || target || ': ' || status || ', asked by ' || requested_by "
        "|| ', decided by ' || decided_by", "mode = 'live'", "kind", "8"), "Did another person approve it, and did it work?",
        "Actions in live mode only."),
    "actions": Source("All response actions", "database", _sql(
        "response_actions", "requested_at", "mode || ': ' || kind || ' ' || target || ', ' || status", stratum="mode"),
        "Does the mode say what happened?", "Live and simulated actions."),
    "duties": Source("Duties to tell an authority", "database", _sql(
        "notification_duties", "created_at", "clause || ', ' || stage || ' to ' || recipient || ': ' || status",
        stratum="status", risk="8"), "Was the decision right and the message in time?", "Duties that began in the period."),
    "payment_changes": Source("Changes in payment systems", "events", _ch(
        "{analytics}.security_events", "toString(event_id)", "timestamp",
        "concat(source_name, ': ', action, ' by ', user, ', ', message)",
        "action IN ('limit_changed', 'beneficiary_changed', 'account_reactivated', 'database_query', "
        "'config_changed', 'key_changed', 'group_member_added') AND startsWith(source_type, 'bank')", "action", "4"),
        "Is there a ticket, and did two people agree?", "Events that the payment systems sent."),
    "reconciliations": Source("Business days of payment sources", "database", _sql(
        "reconciliations", "checked_at", "source_name || ', ' || business_date || ': ' || status || ', ' || explanation",
        stratum="status", risk="CASE status WHEN 'complete' THEN 1 ELSE 8 END",
        key="source_name || ' ' || business_date || ' ' || batch"), "Was every difference explained?",
        "Days that OriSOC compared. Sources without numbers or totals are not here."),
    "maker_checker": Source("Payments that one person did alone", "events", _ch(
        _ALERT, "toString(a.id)", "a.created_at", "concat(a.severity, ': ', a.title, ', ', s.now)",
        "a.rule_name ILIKE '%both steps of a payment%'", "s.now", "8"), "Was there an exception, or a consequence?",
        "Alerts of the rule about one person in both roles.", restricted=True),
    "referrals": Source("Restricted referrals", "database", _sql(
        "referrals", "created_at", "kind || ': ' || title || ', ' || status", stratum="kind", risk="8"),
        "Did the right person decide in time?", "Only for people who may read referrals.", restricted=True),
    "assets": Source("Assets of high and critical importance", "database", _sql(
        "assets", "first_seen", "name || ', ' || kind || ', owner ' || coalesce(nullif(owner, ''), 'nobody')",
        "criticality >= 3", "kind", "4"), "Does it send logs, and has it an owner?",
        "Assets that OriSOC knows.", is_state=True),
    "vulnerabilities": Source("Serious vulnerabilities", "database", _sql(
        "asset_vulnerabilities v JOIN assets a ON a.id = v.asset_id", "v.found_at",
        "a.name || ', ' || v.cve || ', ' || v.status", "v.cvss >= 7 OR v.exploited", "v.status",
        "CASE WHEN v.exploited THEN 8 ELSE 3 END", "v.asset_id || ' ' || v.cve"), "Was it repaired in time?",
        "Vulnerabilities with a score of 7 or more, or that attackers use."),
    "suppliers": Source("Companies", "database", _sql(
        "config_records", "created_at", "name || ', ' || (data->>'service')", "kind = 'third_party' AND status <> 'deleted'",
        key="id::text"), "Is there a contract and a report?", "Companies under Assurance.", is_state=True),
    "ai_requests": Source("Requests to language models", "database", _sql(
        "ai_log", "ts", "provider || ' ' || model || ', ' || purpose || ', ' || outcome || ' ' || failure",
        stratum="provider", risk="CASE WHEN is_local THEN 1 ELSE 4 END"), "Was the model approved for this purpose?",
        "Every request, also those that were stopped."),
    "ai_drafts": Source("Drafts of the assistant", "database", _sql(
        "ai_drafts", "created_at", "workflow || ', ' || status || ' by ' || decided_by || ', ' || reason",
        stratum="status"), "Did a person decide, and why?", "Drafts of the eight workflows."),
    "checkpoints": Source("Checkpoints of the audit log", "database", _sql(
        "audit_checkpoints", "made_at", "'number ' || number || ', ' || records || ' records, ' || "
        "CASE WHEN copied_at IS NULL THEN 'not copied' ELSE 'copied' END", key="number::text"),
        "Is the sum the same at the independent receiver?", "Every checkpoint."),
    "report_access": Source("Who read and downloaded reports", "database", _sql(
        "report_access", "ts", "actor || ': ' || what || ' ' || form", stratum="what"), "Did this person need it?",
        "Reports of version 0.7. Older ones are in the audit log as report.download."),
    "control_exceptions": Source("Exceptions from controls", "database", _sql(
        "control_exceptions", "asked_at", "control || ', until ' || until::date || ', ' || status || ' by ' || decided_by",
        stratum="status", risk="5"), "Is the risk understood, and what makes up for it?", "Exceptions that were asked for."),
}  # fmt: skip

POPULATIONS: dict[str, Source] = {
    **{name: Source(p.title, p.source, p.what, p.about, "Everything that OriSOC recorded in the period.")
       for name, p in assurance.POPULATIONS.items()},
    **_NEW,
}  # fmt: skip


def read(
    pg: Postgres,
    db: Database,
    name: str,
    start: datetime,
    end: datetime,
    *,
    restricted: bool = False,
) -> list[dict[str, Any]]:
    found = POPULATIONS.get(name)
    if found is None:
        raise BadRequestError("There is no such population.")
    if found.restricted and not restricted:
        raise ForbiddenError("Only people who may read restricted referrals can see this.")
    if found.is_state:  # what there is now, whenever it began
        start = datetime(2000, 1, 1, tzinfo=end.tzinfo)
    if found.kind == "database":
        rows = [dict(r) for r in pg.all(found.what, {"a": start, "b": end})]
    else:
        sql = found.what
        if found.kind == "audit":
            names = ", ".join(f"'{n}'" for n in found.what.split(","))  # from the table above
            sql = _ch("{app}.audit_log", "toString(event_id)", "ts",
                      "concat(action, ' ', resource, ' by ', actor_email, ' (', toString(outcome), ')')",
                      f"action IN ({names})", "action")  # fmt: skip
        sql = sql.replace("{app}", db.app).replace("{analytics}", db.analytics)
        if name == "accounts":
            sql = sql.replace("WHERE (1)", "WHERE (tenant = {t:String})")
        rows = db.query(sql, {"a": start, "b": end, "t": pg.tenant}, account="rw").dicts()
    if len(rows) > MAX_ITEMS:
        raise BadRequestError("There are too many items. Use a shorter period.")
    return [{"stratum": "", "risk": 1, **r, "id": str(r["id"])} for r in rows]


def describe(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "counted": len(items), "by_source": dict(Counter(i["stratum"] or "all" for i in items)),
        "sha256": hashlib.sha256("\n".join(sorted(i["id"] for i in items)).encode()).hexdigest(),
    }  # fmt: skip
