"""The approved datasets of reports and boards.

Every one is a bounded, read-only question with fixed columns. A person who designs a report
chooses among them and never writes a query. In the texts below, `:a` and `:b` are the period,
`:now` the moment of the snapshot, and `:case` the case of a report about one.
"""

import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from psycopg.rows import tuple_row

from app.core.errors import AppError
from app.reporting.tables import NOTHING, Table
from app.services.users import Permission

logger = logging.getLogger("reporting")
LIMIT = 500


@dataclass(frozen=True)
class Period:
    start: datetime
    end: datetime
    now: datetime  # when the snapshot is taken: nothing later gets in
    case_id: UUID | None = None


Work = Callable[[Any, Period], tuple[list[list[Any]], str]]


@dataclass(frozen=True)
class Dataset:
    id: str
    title: str
    columns: list[str]
    needs: tuple[str, ...]
    source: str
    engine: Literal["pg", "ch", "py"]
    sql: str = ""
    exists: str = ""  # a question whose answer is 0 when the source itself is missing
    missing: str = ""  # what to do then
    work: Work | None = None
    is_state: bool = False  # as it is now, whatever the period
    is_for_case: bool = False
    chart: str = ""
    limits: str = ""  # what the rows cannot show
    people: bool = field(default=False)  # names persons, so the report is confidential


DATASETS: dict[str, Dataset] = {}


def _add(
    kind: Literal["pg", "ch"],
    id: str,
    title: str,
    columns: str,
    needs: str,
    source: str,
    sql: str,
    **more: Any,
) -> None:
    DATASETS[id] = Dataset(
        id, title, columns.split("|"), tuple(needs.split()), source, kind, sql, **more
    )


def _py(
    id: str, title: str, columns: str, needs: str, source: str, **more: Any
) -> Callable[[Work], Work]:
    def keep(work: Work) -> Work:
        DATASETS[id] = Dataset(
            id, title, columns.split("|"), tuple(needs.split()), source, "py", work=work, **more
        )
        return work

    return keep


# --- alerts ---------------------------------------------------------------------------------------

_ALERTS = """(SELECT a.id AS id, a.rule_name AS rule_name, a.title AS title, a.severity AS severity, a.mitre AS mitre, a.first_seen AS first_seen,
 a.created_at AS created_at, a.event_count AS event_count, a.user AS user, a.host AS host, a.src_ip AS src_ip, a.risk_score AS risk_score,
 a.threat_score AS threat_score, if(s.st = '', 'new', s.st) AS status, s.who AS assignee, s.ack AS acknowledged_at, s.ended AS closed_at
 FROM {app}.alerts AS a FINAL LEFT JOIN (SELECT alert_id, toString(argMax(status, version)) AS st, argMax(assignee, version) AS who,
 argMax(acknowledged_at, version) AS ack, argMax(closed_at, version) AS ended FROM {app}.alert_state GROUP BY alert_id) AS s ON s.alert_id = a.id
 WHERE a.created_at < :b)"""
_OPEN = "(closed_at IS NULL OR toYear(closed_at) < 1971) AND status IN ('new', 'investigating')"
_RULES_ON = "SELECT count() FROM {app}.detection_rules FINAL WHERE is_enabled AND NOT is_deleted"
_NO_RULES = "No detection rule is on, so no alert could be raised."

_add("ch", "alert_queue", "Live alert queue", "Alert|Severity|Risk|Status|Assigned to|Raised|Id", "alerts:read", "Alerts",
     f"SELECT title, severity, risk_score, status, assignee, created_at, id FROM {_ALERTS} WHERE {_OPEN} "
     "ORDER BY toInt8(severity) DESC, risk_score DESC, created_at", exists=_RULES_ON, missing=_NO_RULES, is_state=True, people=True)  # fmt: skip
_add("ch", "urgent_unassigned", "Urgent alerts that nobody has", "Alert|Severity|Risk|Raised|Minutes waiting|Id", "alerts:read", "Alerts",
     f"SELECT title, severity, risk_score, created_at, dateDiff('minute', created_at, :now), id FROM {_ALERTS} WHERE {_OPEN} AND assignee = '' "
     "AND severity IN ('critical', 'high') ORDER BY toInt8(severity) DESC, created_at", exists=_RULES_ON, missing=_NO_RULES, is_state=True)  # fmt: skip
_add("ch", "alerts_raised", "Alerts of the period", "Alert|Severity|Risk|Status|Host|User|Raised|Id", "alerts:read", "Alerts",
     f"SELECT title, severity, risk_score, status, host, user, created_at, id FROM {_ALERTS} WHERE created_at >= :a "
     "ORDER BY toInt8(severity) DESC, risk_score DESC, created_at", exists=_RULES_ON, missing=_NO_RULES, people=True)  # fmt: skip
_add("ch", "alert_disposition", "What became of the alerts", "Severity|Raised|Not looked at|In work|Confirmed|False alarm", "alerts:read", "Alerts",
     f"SELECT severity, count(), countIf(status = 'new'), countIf(status = 'investigating'), countIf(status = 'resolved'), "
     f"countIf(status = 'false_positive') FROM {_ALERTS} WHERE created_at >= :a GROUP BY severity ORDER BY toInt8(severity) DESC",
     exists=_RULES_ON, missing=_NO_RULES, chart="bar")  # fmt: skip
_add("ch", "alerts_by_day", "Alerts per day", "Day|Alerts|Critical and high", "alerts:read", "Alerts",
     f"SELECT toDate(created_at) AS day, count(), countIf(severity IN ('critical', 'high')) FROM {_ALERTS} WHERE created_at >= :a "
     "GROUP BY day ORDER BY day", exists=_RULES_ON, missing=_NO_RULES, chart="line")  # fmt: skip
_add("ch", "alerts_by_rule", "Alerts per rule", "Rule|Alerts|False alarms|Share of false alarms, %", "alerts:read", "Alerts",
     f"SELECT rule_name, count() AS n, countIf(status = 'false_positive') AS f, if(countIf(status IN ('resolved', 'false_positive')) = 0, NULL, "
     f"round(100 * f / countIf(status IN ('resolved', 'false_positive')), 1)) FROM {_ALERTS} WHERE created_at >= :a GROUP BY rule_name "
     "ORDER BY n DESC", exists=_RULES_ON, missing=_NO_RULES, chart="bar",
     limits="The share counts only alerts that somebody judged.")  # fmt: skip
_add("ch", "noisy_rules", "Rules with many false alarms", "Rule|Judged|False alarms|Share of false alarms, %", "alerts:read", "Alerts",
     f"SELECT rule_name, countIf(status IN ('resolved', 'false_positive')) AS j, countIf(status = 'false_positive') AS f, round(100 * f / j, 1) AS p "
     f"FROM {_ALERTS} WHERE created_at >= :a GROUP BY rule_name HAVING j > 0 AND f > 0 ORDER BY f DESC, p DESC",
     exists=_RULES_ON, missing=_NO_RULES, chart="bar")  # fmt: skip
_add("ch", "techniques", "ATT&CK techniques in alerts", "Technique|Alerts|Hosts|Last", "alerts:read", "Alerts",
     f"SELECT arrayJoin(mitre) AS t, count() AS n, uniqExactIf(host, host != ''), max(created_at) FROM {_ALERTS} WHERE created_at >= :a "
     "GROUP BY t ORDER BY n DESC", exists=_RULES_ON, missing=_NO_RULES, chart="bar")  # fmt: skip
_add("ch", "triage_sample", "Sample of closed alerts for a second look", "Alert|Severity|Status|Assigned to|Minutes until closed|Id", "alerts:read",
     "Alerts", f"SELECT title, severity, status, assignee, dateDiff('minute', created_at, closed_at), id FROM {_ALERTS} WHERE closed_at >= :a AND "
     "closed_at < :b AND status IN ('resolved', 'false_positive') ORDER BY cityHash64(id) LIMIT 25", exists=_RULES_ON, missing=_NO_RULES, people=True,
     limits="Twenty-five alerts in an order that nobody chose. The same period always gives the same ones.")  # fmt: skip
_add("ch", "recurring_alerts", "What keeps coming back", "Rule|Host|User|Alerts|Days|Last", "alerts:read", "Alerts",
     f"SELECT rule_name, host, user, count() AS n, uniqExact(toDate(created_at)) AS d, max(created_at) FROM {_ALERTS} WHERE created_at >= :a "
     "GROUP BY rule_name, host, user HAVING d > 1 ORDER BY n DESC", exists=_RULES_ON, missing=_NO_RULES, people=True)  # fmt: skip
_add("ch", "affected_entities", "Hosts and users in alerts", "Host|User|Alerts|Highest risk|Last", "alerts:read", "Alerts",
     f"SELECT host, user, count(), max(risk_score) AS r, max(created_at) FROM {_ALERTS} WHERE created_at >= :a AND (host != '' OR user != '') "
     "GROUP BY host, user ORDER BY r DESC, count() DESC", exists=_RULES_ON, missing=_NO_RULES, people=True)  # fmt: skip
_add("ch", "intel_alerts", "Alerts from threat intelligence", "Alert|Severity|Score|Host|Raised|Id", "alerts:read", "Alerts",
     f"SELECT title, severity, threat_score, host, created_at, id FROM {_ALERTS} WHERE created_at >= :a AND threat_score > 0 ORDER BY threat_score DESC",
     exists="SELECT count() FROM {app}.indicators FINAL WHERE NOT is_deleted", missing="No indicator is loaded, so nothing could match.")  # fmt: skip

# --- cases ----------------------------------------------------------------------------------------

_C = "'#' || number"
_RANK = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC"
_add("pg", "open_cases", "Open investigations", "Case|Title|Severity|Status|Assigned to|Opened", "cases:read", "Cases",
     f"SELECT {_C}, title, severity, status, assignee, created_at FROM cases WHERE status <> 'closed' AND created_at < :b ORDER BY {_RANK}, number",
     is_state=True, people=True)  # fmt: skip
_add("pg", "incident_register", "Incident register", "Case|Title|Severity|Status|Result|Opened|Closed", "cases:read", "Cases",
     f"SELECT {_C}, title, severity, status, resolution, created_at, closed_at FROM cases WHERE created_at < :b AND "
     f"(closed_at IS NULL OR closed_at >= :a) ORDER BY {_RANK}, number DESC")  # fmt: skip
_add("pg", "material_incidents", "Material incidents", "Case|Title|Severity|Status|Result|Opened|Contained|Recovered", "cases:read", "Cases",
     f"SELECT {_C}, title, severity, status, resolution, created_at, contained_at, recovered_at FROM cases WHERE created_at < :b AND "
     f"(closed_at IS NULL OR closed_at >= :a) AND severity IN ('critical', 'high') AND resolution NOT IN ('false_positive', 'duplicate', 'benign') "
     f"ORDER BY {_RANK}, number DESC")  # fmt: skip
_add("pg", "escalations", "Escalations", "Case|Title|Severity|Level|Status|Escalated|By", "cases:read", "Case history",
     "SELECT '#' || c.number, c.title, c.severity, a.text, c.status, a.ts, a.actor FROM case_activity a JOIN cases c ON c.id = a.case_id "
     "WHERE a.kind = 'escalation' AND a.ts >= :a AND a.ts < :b ORDER BY a.ts DESC", people=True)  # fmt: skip
_add("pg", "unresolved_escalations", "Escalations that are still open", "Case|Title|Severity|Level|Assigned to|Opened", "cases:read", "Cases",
     f"SELECT {_C}, title, severity, escalation, assignee, created_at FROM cases WHERE escalation > 0 AND status <> 'closed' AND created_at < :b "
     "ORDER BY escalation DESC, created_at", is_state=True, people=True)  # fmt: skip
_add("pg", "reopened_cases", "Cases that were opened again", "Case|Title|Severity|Opened again|By|Status now", "cases:read", "Case history",
     "SELECT '#' || c.number, c.title, c.severity, a.ts, a.actor, c.status FROM case_activity a JOIN cases c ON c.id = a.case_id WHERE a.kind = 'status' "
     "AND a.text LIKE 'closed to %%' AND a.ts >= :a AND a.ts < :b ORDER BY a.ts DESC", people=True)  # fmt: skip
_add("pg", "backlog_aging", "Age of open cases", "Severity|Up to 1 day|1 to 7 days|8 to 30 days|Over 30 days|All", "cases:read", "Cases",
     "SELECT severity, count(*) FILTER (WHERE :now - created_at <= interval '1 day'), count(*) FILTER (WHERE :now - created_at > interval '1 day' AND "
     ":now - created_at <= interval '7 days'), count(*) FILTER (WHERE :now - created_at > interval '7 days' AND :now - created_at <= interval '30 days'), "
     "count(*) FILTER (WHERE :now - created_at > interval '30 days'), count(*) FROM cases WHERE status <> 'closed' AND created_at < :b "
     f"GROUP BY severity ORDER BY {_RANK}", is_state=True, chart="bar")  # fmt: skip
_add("pg", "workload_people", "Cases per person", "Person|Open|Critical and high|Closed in the period|Oldest", "cases:read", "Cases",
     "SELECT CASE assignee WHEN '' THEN 'nobody' ELSE assignee END AS who, count(*) FILTER (WHERE status <> 'closed'), count(*) FILTER (WHERE status <> 'closed' "
     "AND severity IN ('critical', 'high')), count(*) FILTER (WHERE closed_at >= :a AND closed_at < :b), min(created_at) FILTER (WHERE status <> 'closed') "
     "FROM cases WHERE created_at < :b AND (status <> 'closed' OR closed_at >= :a) GROUP BY who ORDER BY 2 DESC, 1", people=True, chart="bar")  # fmt: skip
_add("pg", "next_actions", "Tasks that are open", "Case|Task|Assigned to|Due|Status", "cases:read", "Tasks of cases",
     "SELECT '#' || c.number, t.title, t.assignee, t.due_at, t.status FROM case_tasks t JOIN cases c ON c.id = t.case_id WHERE t.closed_at IS NULL "
     "AND t.created_at < :b ORDER BY t.due_at NULLS LAST, c.number", is_state=True, people=True)  # fmt: skip
_add("pg", "handovers", "Handovers", "From|To|What matters|Given|Taken over", "cases:read", "Handovers",
     "SELECT from_person, to_person, summary, created_at, accepted_at FROM handovers WHERE created_at >= :a AND created_at < :b ORDER BY created_at DESC",
     people=True)  # fmt: skip

# --- one case -------------------------------------------------------------------------------------

_add("pg", "case_facts", "The incident", "Case|Title|Severity|Status|Result|Opened|Noticed|Contained|Recovered|Closed", "cases:read", "Cases",
     f"SELECT {_C}, title, severity, status, resolution, created_at, acknowledged_at, contained_at, recovered_at, closed_at FROM cases WHERE id = :case",
     is_for_case=True)  # fmt: skip
_add("pg", "case_description", "What is known", "What|Text", "cases:read", "Cases",
     "SELECT * FROM (SELECT 'Description' AS k, description AS v FROM cases WHERE id = :case UNION ALL SELECT 'Conclusion', closing_note FROM cases "
     "WHERE id = :case) AS t WHERE v <> ''", is_for_case=True)  # fmt: skip
_add("pg", "case_history", "Decisions and changes", "Time|What|By|Text", "cases:read", "Case history",
     "SELECT ts, kind, actor, text FROM case_activity WHERE case_id = :case AND ts < :now ORDER BY ts, id", is_for_case=True, people=True)  # fmt: skip
_add("pg", "case_evidence", "Evidence inventory", "Title|Kind|Happened|Added by|Added|SHA-256", "cases:read", "Evidence of cases",
     "SELECT title, kind, happened_at, added_by, added_at, sha256 FROM case_evidence WHERE case_id = :case AND added_at < :now ORDER BY happened_at NULLS LAST, added_at",
     is_for_case=True)  # fmt: skip
_add("pg", "case_actions", "Containment and recovery", "Action|Target|Mode|Status|Asked by|Decided by|Time|Result", "cases:read", "Response actions",
     "SELECT kind, target, mode, status, requested_by, decided_by, requested_at, result FROM response_actions WHERE case_id = :case ORDER BY requested_at",
     is_for_case=True, people=True)  # fmt: skip
_add("pg", "case_tasks", "Lessons and follow-up", "Task|Assigned to|Due|Status|Note", "cases:read", "Tasks of cases",
     "SELECT title, assignee, due_at, status, note FROM case_tasks WHERE case_id = :case ORDER BY created_at", is_for_case=True, people=True)  # fmt: skip
_add("pg", "case_duties", "Duties to tell authorities", "Recipient|Stage|Clause|Deadline|Status|Receipt", "compliance:read", "Duties",
     "SELECT recipient, stage, clause, deadline, status, receipt FROM notification_duties WHERE case_id = :case ORDER BY deadline", is_for_case=True)  # fmt: skip
_add("pg", "case_custody", "Custody ledger", "Entry|Time|Step|By|Hash", "cases:read", "Chain of custody",
     "SELECT id, ts, step, actor, hash FROM custody_log WHERE subject = 'case:' || :case::text OR subject IN (SELECT 'hold:' || h.id::text FROM legal_holds h WHERE h.case_id = :case::uuid) ORDER BY id",
     is_for_case=True, people=True)  # fmt: skip

# --- response -------------------------------------------------------------------------------------

_add("pg", "pending_approvals", "Actions that wait for a decision", "Action|Target|Mode|Asked by|Asked|Reason", "cases:read", "Response actions",
     "SELECT kind, target, mode, requested_by, requested_at, reason FROM response_actions WHERE status = 'waiting' AND requested_at < :b ORDER BY requested_at",
     is_state=True, people=True)  # fmt: skip
_add("pg", "response_actions", "Response actions", "Action|Target|Mode|Status|Asked by|Decided by|Time", "cases:read", "Response actions",
     "SELECT kind, target, mode, status, requested_by, decided_by, requested_at FROM response_actions WHERE requested_at >= :a AND requested_at < :b "
     "ORDER BY requested_at DESC", people=True, limits="The mode says whether an action was simulated.")  # fmt: skip
_add("pg", "failed_automation", "Automation that failed", "What|Name|Status|Result|Time", "cases:read", "Response actions and playbooks",
     "SELECT * FROM (SELECT 'Action' AS w, kind || ' on ' || target AS n, status, result, requested_at AS t FROM response_actions WHERE status IN ('failed', "
     "'expired') UNION ALL SELECT 'Playbook', name, status, result, started_at FROM playbook_runs WHERE status IN ('failed', 'stopped')) AS x "
     "WHERE t >= :a AND t < :b ORDER BY t DESC")  # fmt: skip
_add("pg", "playbook_runs", "Playbook runs", "Playbook|Version|Status|Started by|Started|Ended", "cases:read", "Playbooks",
     "SELECT name, version, status, started_by, started_at, finished_at FROM playbook_runs WHERE started_at >= :a AND started_at < :b ORDER BY started_at DESC",
     exists="SELECT count(*) FROM config_records WHERE kind = 'playbook'", missing="There is no playbook.")  # fmt: skip

# --- log sources ----------------------------------------------------------------------------------

_EV = "{an}.security_events"
_SOURCES = "SELECT count() FROM {app}.log_sources FINAL WHERE NOT is_deleted"
_NO_SOURCES = "No log source is set up."
_RECEIVED = "SELECT count() FROM {an}.source_activity"
_NOTHING_CAME = "No record was ever received, so this is not known."
_add("pg", "source_outages", "Outages and problems of sources", "Source|Problem|About|Since|Ended", "sources:read", "Checks of the sources",
     "SELECT source_name, kind, subject, since, resolved_at FROM source_problems WHERE since < :b AND (resolved_at IS NULL OR resolved_at >= :a) ORDER BY "
     "resolved_at IS NOT NULL, since DESC", exists="SELECT count(*) FROM source_quality", missing="No source was checked yet, so problems are not known.")  # fmt: skip
_add("ch", "source_coverage", "Expected and received sources", "Source|Kind|Events|Not readable|Last received|State", "sources:read", "Log sources and events",
     "SELECT s.name, a.t, a.e, a.u, a.l, multiIf(a.e = 0, 'nothing received', a.e = a.u, 'not readable', 'received') FROM (SELECT name FROM {app}.log_sources FINAL "
     "WHERE NOT is_deleted AND is_enabled) AS s LEFT JOIN (SELECT source_name, any(source_type) AS t, sum(events) AS e, sum(unparsed) AS u, max(last_received) AS l "
     "FROM {an}.source_activity WHERE hour >= :a AND hour < :b GROUP BY source_name) AS a ON a.source_name = s.name ORDER BY a.e = 0 DESC, s.name",
     exists=_SOURCES, missing=_NO_SOURCES)  # fmt: skip
_add("ch", "parser_quality", "How well records are read", "Source|Records|Not read|Share read, %", "sources:read", "Events",
     "SELECT source_name, sum(events) AS e, sum(unparsed) AS u, round(100 * (e - u) / e, 2) AS p FROM {an}.source_activity WHERE hour >= :a AND hour < :b "
     "GROUP BY source_name HAVING e > 0 ORDER BY p, e DESC", exists=_RECEIVED, missing=_NOTHING_CAME, chart="bar")  # fmt: skip
_add("ch", "field_states", "State of the values", "Source|Events|Field|Filled|Missing|Unknown|Not valid|Made unreadable", "sources:read", "Events",
     "SELECT source_name, count(), x.1, countIf(x.2 = 'filled'), countIf(x.2 = 'missing'), countIf(x.2 = 'unknown'), countIf(x.2 = 'invalid'), countIf(x.2 = 'redacted') FROM (SELECT source_name, "
     "arrayJoin(arrayMap((n, v) -> (n, multiIf(v = '', 'missing', lower(v) IN ('-', 'unknown', 'n/a', 'null', 'none', 'undefined', '?'), 'unknown', match(v, '(?i)([*]{3,}|[[](redacted|masked|hidden))'), 'redacted', "
     "n LIKE '%_ip' AND NOT (isIPv4String(v) OR isIPv6String(v)), 'invalid', 'filled')), ['host', 'user', 'src_ip', 'dst_ip'], [host, user, src_ip, dst_ip])) AS x FROM {an}.security_events "
     "WHERE received_at >= :a AND received_at < :b) GROUP BY source_name, x.1 ORDER BY source_name, x.1", exists=_RECEIVED, missing=_NOTHING_CAME,
     limits="Missing, unknown, not valid and made unreadable are four different things. Only the last one is on purpose.")  # fmt: skip
_add("ch", "clock_skew", "Clocks and late events", "Source|Events|Typical delay, s|From the future|Without a time|Later than 1 hour", "sources:read", "Events",
     f"SELECT source_name, count(), quantileExact(0.5)(dateDiff('second', timestamp, received_at)), countIf(timestamp > received_at + INTERVAL 2 MINUTE OR mapContains(fields, 'original_timestamp')), "
     f"countIf(timestamp = received_at AND NOT mapContains(fields, 'original_timestamp')), countIf(received_at > timestamp + INTERVAL 1 HOUR) FROM {_EV} WHERE received_at >= :a AND received_at < :b "
     "GROUP BY source_name ORDER BY source_name", exists=_RECEIVED, missing=_NOTHING_CAME)  # fmt: skip
_add("ch", "ingestion_by_day", "Events per day", "Day|Events|Not read", "sources:read", "Events",
     "SELECT toDate(hour) AS d, sum(events), sum(unparsed) FROM {an}.source_activity WHERE hour >= :a AND hour < :b GROUP BY d ORDER BY d",
     exists=_RECEIVED, missing=_NOTHING_CAME, chart="line")  # fmt: skip
_add("ch", "service_state", "Services of OriSOC", "Service|Instance|Last sign of life|State", "sources:read", "Heartbeats",
     "SELECT service, instance, max(ts) AS l, if(l > :now - INTERVAL 3 MINUTE, 'works', 'silent') FROM {app}.service_heartbeats GROUP BY service, instance "
     "ORDER BY service", is_state=True)  # fmt: skip
_add("ch", "rule_runtime", "Slowest detection queries", "Rule|Duration, ms|Last run|Error", "sources:read", "Runs of the rules",
     "SELECT r.name, s.duration_ms AS d, s.last_run, s.error FROM (SELECT * FROM {app}.rule_state FINAL) AS s INNER JOIN (SELECT id, name FROM {app}.detection_rules FINAL "
     "WHERE NOT is_deleted) AS r ON r.id = s.rule_id ORDER BY d DESC LIMIT 25", exists=_RULES_ON, missing=_NO_RULES, is_state=True)  # fmt: skip
_add("pg", "storage_growth", "Storage and use per day", "Day|Events|Read, bytes|Stored, bytes|Searches", "sources:read", "Daily use",
     "SELECT day, events, raw_bytes, stored_bytes, searches FROM usage_daily WHERE day >= :a::date AND day <= :b::date ORDER BY day",
     exists="SELECT count(*) FROM usage_daily", missing="Daily use is counted after the first whole day.", chart="line")  # fmt: skip
_add("pg", "queue_lag", "Messages and jobs that wait", "What|Waiting|Oldest|Failed", "sources:read", "Queues",
     "SELECT 'Messages', count(*) FILTER (WHERE status = 'queued'), min(created_at) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE status = 'failed') FROM notifications "
     "UNION ALL SELECT 'Jobs', count(*) FILTER (WHERE status = 'queued'), min(made_at) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE status = 'failed') FROM jobs",
     is_state=True)  # fmt: skip
_add("pg", "delivery_checks", "Test events from end to end", "Sent|Stored|Alert raised|Message sent|Problem", "sources:read", "Test events",
     "SELECT sent_at, stored_at, found_at, told_at, problem FROM canary_runs WHERE sent_at >= :a AND sent_at < :b ORDER BY problem = '', sent_at DESC",
     exists="SELECT count(*) FROM canary_runs", missing="The test events are off, so delivery from end to end is not proven.")  # fmt: skip

# --- detection ------------------------------------------------------------------------------------

_add("pg", "rule_proposals", "Proposals and their comparison", "Title|Kind|Status|Made by|Decided by|Alerts before|Alerts after|Made", "detections:read", "Proposals",
     "SELECT title, kind, status, created_by, decided_by, comparison#>>'{before,alerts}', comparison#>>'{after,alerts}', created_at FROM rule_proposals "
     "WHERE created_at < :b AND (created_at >= :a OR decided_at >= :a) ORDER BY created_at DESC", people=True)  # fmt: skip
_add("ch", "rule_changes", "Changes of rules and returns to earlier ones", "Rule|Changed|By|Removed", "detections:read", "History of the rules",
     "SELECT r.name, h.ts, h.actor, if(h.is_deleted, 'yes', '') FROM {app}.rule_history AS h LEFT JOIN (SELECT id, name FROM {app}.detection_rules FINAL) AS r ON r.id = h.rule_id "
     "WHERE h.ts >= :a AND h.ts < :b ORDER BY h.ts DESC", people=True)  # fmt: skip
_add("ch", "exception_expiry", "Exceptions and when they end", "List|Value|Added|Ends|Note", "detections:read", "Lists that rules use",
     "SELECT list, value, added_at, expires_at, note FROM {app}.list_entries FINAL WHERE NOT is_deleted AND added_at < :b ORDER BY expires_at IS NULL DESC, expires_at",
     is_state=True, limits="An exception without an end stands first.")  # fmt: skip
_add("pg", "silences", "Messages that are held back", "Topic|About|Reason|From|Until|By", "detections:read", "Silences",
     "SELECT topic, matching, reason, starts_at, ends_at, created_by FROM notification_silences WHERE starts_at < :b AND ends_at >= :a ORDER BY ends_at DESC", people=True)  # fmt: skip
_add("ch", "suppression", "Suppression of alerts", "Name|Action|On", "detections:read", "Routing rules",
     "SELECT name, action, is_enabled FROM {app}.routing_rules FINAL WHERE NOT is_deleted ORDER BY position", is_state=True)  # fmt: skip
_add("pg", "hunts", "Hunts", "Hunt|Question|Searched from|Searched until|Steps|Conclusion|By", "logs:read", "Notebooks",
     "SELECT name, data->>'question', data->>'start', data->>'end', jsonb_array_length(data->'cells'), coalesce(nullif(data->>'conclusion', ''), 'not written yet'), created_by "
     "FROM config_records WHERE kind = 'notebook' AND updated_at >= :a AND created_at < :b ORDER BY updated_at DESC", people=True)  # fmt: skip
_add("pg", "hunt_steps", "Steps of the hunts", "Hunt|Step|Kind|Search or note|Records found", "logs:read", "Notebooks",
     "SELECT r.name, c.n, c.cell->>'kind', left(c.cell->>'text', 500), coalesce(c.cell#>>'{result,total}', 'not run') FROM config_records r, "
     "jsonb_array_elements(r.data->'cells') WITH ORDINALITY AS c(cell, n) WHERE r.kind = 'notebook' AND r.updated_at >= :a AND r.created_at < :b ORDER BY r.updated_at DESC, c.n")  # fmt: skip

# --- intelligence ---------------------------------------------------------------------------------

_INTEL = "SELECT count() FROM {app}.indicators FINAL WHERE NOT is_deleted"
_NO_INTEL = "No indicator is loaded. Connect a source of threat intelligence first."
_add("ch", "feed_freshness", "Sources of indicators", "Source|Indicators|Typical score|Last change|Expired", "intel:read", "Indicators",
     "SELECT source, count(), round(avg(score)), max(updated_at), countIf(valid_until < :now) FROM {app}.indicators FINAL WHERE NOT is_deleted GROUP BY source ORDER BY source",
     exists=_INTEL, missing=_NO_INTEL, is_state=True)  # fmt: skip
_add("ch", "indicator_matches", "Indicators in the logs", "Indicator|Source|Score|Events|Hosts|First|Last", "intel:read", "Events",
     f"SELECT threat_indicator, any(threat_source), max(threat_score), count() AS n, uniqExactIf(host, host != ''), min(timestamp), max(timestamp) FROM {_EV} "
     "WHERE timestamp >= :a AND timestamp < :b AND threat_indicator != '' GROUP BY threat_indicator ORDER BY n DESC", exists=_INTEL, missing=_NO_INTEL)  # fmt: skip
_add("ch", "retro_matches", "Indicators found in older logs", "Alert|Severity|Source of the indicator|Found|Id", "intel:read alerts:read", "Searches in older logs",
     "SELECT a.title, a.severity, c.text, a.created_at, a.id FROM (SELECT * FROM {app}.alerts FINAL WHERE created_at >= :a AND created_at < :b) AS a INNER JOIN (SELECT alert_id, any(text) AS text "
     "FROM {app}.alert_activity WHERE kind = 'created' AND actor = 'threat intelligence' GROUP BY alert_id) AS c ON c.alert_id = a.id ORDER BY a.created_at DESC",
     exists=_INTEL, missing=_NO_INTEL)  # fmt: skip
_add("ch", "expired_indicators", "Indicators that are out of date", "Indicator|Kind|Source|Ended", "intel:read", "Indicators",
     "SELECT value, type, source, valid_until FROM {app}.indicators FINAL WHERE NOT is_deleted AND valid_until < :now ORDER BY valid_until DESC",
     exists=_INTEL, missing=_NO_INTEL, is_state=True)  # fmt: skip
_add("pg", "sharing_history", "Indicators that were shared", "Indicator|Kind|Marking|Recipients|Status|Made by|Decided by|Changed", "intel:read", "Sharing",
     "SELECT value, kind, marking, recipients, status, created_by, decided_by, modified_at FROM shared_indicators WHERE modified_at >= :a AND modified_at < :b ORDER BY modified_at DESC")  # fmt: skip
_add("ch", "campaigns", "Labels of indicators that matched", "Label|Indicators", "intel:read", "Indicators",
     f"SELECT arrayJoin(labels) AS l, count() AS n FROM {{app}}.indicators FINAL WHERE NOT is_deleted AND value IN (SELECT threat_indicator FROM {_EV} WHERE "
     "timestamp >= :a AND timestamp < :b AND threat_indicator != '') GROUP BY l ORDER BY n DESC", exists=_INTEL, missing=_NO_INTEL,
     limits="The labels are those of the source. OriSOC does not say who is behind an attack.")  # fmt: skip

# --- people ---------------------------------------------------------------------------------------

_add("ch", "privileged_activity", "Use of higher rights", "User|Times|Hosts|First|Last", "logs:read", "Events",
     f"SELECT user, count() AS n, uniqExact(host), min(timestamp), max(timestamp) FROM {_EV} WHERE timestamp >= :a AND timestamp < :b AND action = 'privilege_use' AND user != '' "
     "GROUP BY user ORDER BY n DESC", people=True, exists=_RECEIVED, missing=_NOTHING_CAME)  # fmt: skip
_add("ch", "failed_logons", "Failed sign-ins", "User|Failed|Addresses|Hosts|Last", "logs:read", "Events",
     f"SELECT user, count() AS n, uniqExactIf(src_ip, src_ip != ''), uniqExact(host), max(timestamp) FROM {_EV} WHERE timestamp >= :a AND timestamp < :b AND action = 'logon' AND "
     "outcome = 'failure' AND user != '' GROUP BY user ORDER BY n DESC", people=True, exists=_RECEIVED, missing=_NOTHING_CAME)  # fmt: skip
_add("ch", "anomalies", "Behaviour out of the ordinary", "Kind|Who|What|Seen|Expected|Score|Why|Day", "logs:read", "Behaviour analysis",
     "SELECT kind, entity, feature, observed, expected, score, explanation, day FROM {an}.anomalies FINAL WHERE day >= toDate(:a) AND day <= toDate(:b) ORDER BY score DESC",
     people=True, limits="Out of the ordinary is not the same as harmful.")  # fmt: skip
_add("ch", "account_changes", "Changes of accounts and groups", "Time|Host|By|Account|What", "logs:read", "Events",
     f"SELECT timestamp, host, user, target_user, action FROM {_EV} WHERE timestamp >= :a AND timestamp < :b AND action IN ('account_created', 'account_deleted', 'account_changed', "
     "'password_changed', 'password_reset', 'group_member_added', 'group_member_removed') ORDER BY timestamp DESC", people=True, exists=_RECEIVED, missing=_NOTHING_CAME)  # fmt: skip
_add("pg", "access_reviews", "Reviews of rights", "Review|Made|Due|Closed|Accounts|Decided|To remove", "users:manage", "Reviews of rights",
     "SELECT r.title, r.created_at, r.due_at, r.closed_at, count(i.*), count(*) FILTER (WHERE i.decision <> ''), count(*) FILTER (WHERE i.decision = 'remove') FROM access_reviews r "
     "LEFT JOIN access_review_items i ON i.review_id = r.id WHERE r.created_at < :b GROUP BY r.id ORDER BY r.created_at DESC")  # fmt: skip
_add("pg", "emergency_access", "Rights for a short time", "Person|Rights|Reason|Ticket|Status|Given by|From|Until|Reviewed by", "users:manage", "Elevations",
     "SELECT email, permissions, reason, ticket, status, decided_by, decided_at, ends_at, reviewed_by FROM elevations WHERE requested_at >= :a AND requested_at < :b ORDER BY requested_at DESC",
     people=True)  # fmt: skip
_add("ch", "exports", "Exports and downloads", "Time|Who|What|Resource|Outcome", "audit:read", "Audit log",
     "SELECT ts, actor_email, action, resource, outcome FROM {app}.audit_log WHERE ts >= :a AND ts < :b AND (action LIKE 'export.%' OR action LIKE '%.download' OR action = 'case.package') "
     "ORDER BY ts DESC", people=True)  # fmt: skip
_add("ch", "denied_access", "Access that was refused", "Time|Who|What|Resource", "audit:read", "Audit log",
     "SELECT ts, actor_email, action, resource FROM {app}.audit_log WHERE ts >= :a AND ts < :b AND outcome IN ('denied', 'failure') ORDER BY ts DESC", people=True)  # fmt: skip
_add("pg", "referrals", "Restricted referrals", "Referral|Kind|Title|Status|Made|Decided by|Decision", "restricted:read", "Referrals",
     "SELECT left(id::text, 8), kind, title, status, created_at, decided_by, decision FROM referrals WHERE created_at < :b AND (created_at >= :a OR decided_at IS NULL OR decided_at >= :a) "
     "ORDER BY created_at DESC", people=True)  # fmt: skip

# --- payments -------------------------------------------------------------------------------------

_PAY = "SELECT count() FROM {an}.security_events WHERE timestamp >= :a AND timestamp < :b AND category = 'payment'"
_NO_PAY = "No payment events arrived in this period. Connect a payment system first."
_add("pg", "reconciliation", "Payments that were claimed and received", "Source|Day|Batch|State|Claimed|Received|Explained by", "sources:read", "Completeness of payments",
     "SELECT source_name, business_date, batch, status, figures#>>'{claim,records}', figures->>'records', explained_by FROM reconciliations WHERE business_date >= :a::date AND business_date <= :b::date "
     "ORDER BY status = 'complete', business_date DESC", exists="SELECT count(*) FROM config_records WHERE kind = 'completeness'",
     missing="No payment source has a plan for its completeness.")  # fmt: skip
_add("pg", "sequence_gaps", "Gaps in transaction numbers", "Source|Day|Batch|Missing numbers", "sources:read", "Completeness of payments",
     "SELECT source_name, business_date, batch, figures->>'missing' FROM reconciliations WHERE business_date >= :a::date AND business_date <= :b::date AND coalesce(figures->>'missing', '0') <> '0' "
     "ORDER BY business_date DESC", exists="SELECT count(*) FROM config_records WHERE kind = 'completeness'",
     missing="No payment source has a plan for its completeness.")  # fmt: skip
_add("ch", "payment_alerts", "Alerts about payments", "Alert|Severity|User|Raised|Status|Id", "alerts:read", "Alerts",
     f"SELECT title, severity, user, created_at, status, id FROM {_ALERTS} WHERE created_at >= :a AND (match(rule_name, '(?i)payment|swift|transfer|operator|teller|limit|settlement|beneficiary|card')) "
     "ORDER BY toInt8(severity) DESC, created_at DESC", exists=_PAY, missing=_NO_PAY, people=True)  # fmt: skip
_add("ch", "payment_activity", "Payment events", "Source|Action|Outcome|Events|Users", "logs:read", "Events",
     f"SELECT source_name, action, outcome, count() AS n, uniqExact(user) FROM {_EV} WHERE timestamp >= :a AND timestamp < :b AND category = 'payment' GROUP BY source_name, action, outcome ORDER BY n DESC",
     exists=_PAY, missing=_NO_PAY)  # fmt: skip
_add("ch", "operator_conflicts", "One person in both roles", "Payment|User|Events|First|Last", "logs:read", "Events",
     f"SELECT fields['transaction_id'] AS t, user, count(), min(timestamp), max(timestamp) FROM {_EV} WHERE timestamp >= :a AND timestamp < :b AND category = 'payment' AND t != '' AND user != '' "
     "AND action IN ('payment_created', 'payment_approved', 'payment_released', 'payment_entered') GROUP BY t, user HAVING uniqExact(action) > 1 AND countIf(action = 'payment_approved') > 0 ORDER BY min(timestamp) DESC",
     exists=_PAY, missing=_NO_PAY, people=True)  # fmt: skip

# --- exposure -------------------------------------------------------------------------------------

_ASSETS = "SELECT count(*) FROM assets"
_NO_ASSETS = "The inventory is empty."
_VULNS = "SELECT count(*) FROM asset_vulnerabilities"
_NO_VULNS = "No scanner result was read, so weaknesses are not known."
_add("pg", "asset_gaps", "Gaps in the inventory", "Asset|Kind|Importance|Owner|Confirmed|Last seen", "assets:read", "Assets",
     "SELECT name, kind, criticality, owner, CASE WHEN is_confirmed THEN 'yes' ELSE 'no' END, last_seen FROM assets WHERE owner = '' OR NOT is_confirmed OR last_seen < :now - interval '30 days' "
     "ORDER BY criticality DESC, name", exists=_ASSETS, missing=_NO_ASSETS, is_state=True)  # fmt: skip
_add("pg", "critical_vulnerabilities", "Critical weaknesses", "Asset|Importance|CVE|CVSS|Used by attackers|Found|Days open", "assets:read", "Weaknesses of assets",
     "SELECT a.name, a.criticality, v.cve, v.cvss::float, CASE WHEN v.exploited THEN 'yes' ELSE '' END, v.found_at, extract(day FROM :now - v.found_at)::int FROM asset_vulnerabilities v JOIN assets a "
     "ON a.id = v.asset_id WHERE v.status = 'open' AND v.confidence >= 50 AND (v.cvss >= 9 OR v.exploited) ORDER BY v.exploited DESC, a.criticality DESC, v.cvss DESC",
     exists=_VULNS, missing=_NO_VULNS, is_state=True)  # fmt: skip
_add("pg", "critical_asset_exposure", "Important systems with open weaknesses", "Asset|Importance|Owner|Open|Used by attackers|Highest CVSS", "assets:read", "Weaknesses of assets",
     "SELECT a.name, a.criticality, a.owner, count(*), count(*) FILTER (WHERE v.exploited), max(v.cvss)::float FROM assets a JOIN asset_vulnerabilities v ON v.asset_id = a.id AND v.status = 'open' "
     "AND v.confidence >= 50 WHERE a.criticality >= 3 GROUP BY a.id ORDER BY 5 DESC, 6 DESC", exists=_VULNS, missing=_NO_VULNS, is_state=True, chart="bar")  # fmt: skip
_add("pg", "business_services", "Business services with open weaknesses", "Service|Assets|Open|Used by attackers", "assets:read", "Tags of assets",
     "SELECT t.tag, count(DISTINCT a.id), count(v.*), count(v.*) FILTER (WHERE v.exploited) FROM assets a CROSS JOIN LATERAL unnest(a.tags) AS t(tag) LEFT JOIN asset_vulnerabilities v ON v.asset_id = a.id "
     "AND v.status = 'open' GROUP BY t.tag ORDER BY 4 DESC, 3 DESC", exists="SELECT count(*) FROM assets WHERE tags <> '{}'",
     missing="No asset has a tag. A tag such as payments says which service needs it.", is_state=True)  # fmt: skip
_add("pg", "vulnerability_aging", "Age of open weaknesses", "Severity|Up to 30 days|31 to 90 days|Over 90 days|All", "assets:read", "Weaknesses of assets",
     "SELECT CASE WHEN cvss >= 9 THEN 'critical' WHEN cvss >= 7 THEN 'high' WHEN cvss >= 4 THEN 'medium' ELSE 'low' END AS s, count(*) FILTER (WHERE :now - found_at <= interval '30 days'), "
     "count(*) FILTER (WHERE :now - found_at > interval '30 days' AND :now - found_at <= interval '90 days'), count(*) FILTER (WHERE :now - found_at > interval '90 days'), count(*) "
     "FROM asset_vulnerabilities WHERE status = 'open' GROUP BY s ORDER BY min(-cvss)", exists=_VULNS, missing=_NO_VULNS, is_state=True, chart="bar")  # fmt: skip
_add("pg", "patch_exceptions", "Weaknesses that were accepted", "Asset|CVE|CVSS|Found", "assets:read", "Weaknesses of assets",
     "SELECT a.name, v.cve, v.cvss::float, v.found_at FROM asset_vulnerabilities v JOIN assets a ON a.id = v.asset_id WHERE v.status = 'accepted' ORDER BY v.cvss DESC",
     exists=_VULNS, missing=_NO_VULNS, is_state=True)  # fmt: skip

# --- compliance and audits --------------------------------------------------------------------------

_MEASURED = "SELECT count(*) FROM control_results"
_NOT_MEASURED = "No control was measured yet."
_add("pg", "control_failures", "Controls that failed", "Control|Part|State|What was found|Measured", "compliance:read", "Results of controls",
     "SELECT * FROM (SELECT DISTINCT ON (control, scope) control, scope, state, summary, measured_at FROM control_results WHERE measured_at < :b ORDER BY control, scope, measured_at DESC) AS r "
     "WHERE state IN ('failed', 'partial', 'unknown') ORDER BY state, control", exists=_MEASURED, missing=_NOT_MEASURED)  # fmt: skip
_add("pg", "evidence_index", "Evidence of the period", "Control|Part|State|From|Until|Measured|Method|By|Result", "compliance:read", "Results of controls",
     "SELECT control, scope, state, from_ts, to_ts, measured_at, method, made_by, left(id::text, 8) FROM control_results WHERE measured_at >= :a AND measured_at < :b ORDER BY control, measured_at DESC",
     exists=_MEASURED, missing=_NOT_MEASURED)  # fmt: skip
_add("pg", "exception_register", "Accepted exceptions", "Control|Part|Reason|Risk|Instead|Until|Status|Approved by", "compliance:read", "Exceptions",
     "SELECT control, scope, reason, risk, compensating, until, status, decided_by FROM control_exceptions WHERE asked_at < :b AND (ended_at IS NULL OR ended_at >= :a) ORDER BY until")  # fmt: skip
_add("pg", "sample_results", "Samples and their results", "Sample|Population|Items in it|Method|Drawn|Status|Exceptions|Conclusion", "audits:read", "Samples of audits",
     "SELECT title, population, counted, method, size, status, (SELECT count(*) FROM jsonb_array_elements(items) AS i WHERE i->>'result' = 'exception'), conclusion FROM audit_samples "
     "WHERE made_at >= :a AND made_at < :b ORDER BY made_at")  # fmt: skip
_add("pg", "findings_open", "Open findings", "Finding|Title|Severity|Control|Owner|Due|Status|Opened", "compliance:read", "Findings",
     f"SELECT 'F-' || number, title, severity, control, owner, due_at, status, created_at FROM findings WHERE status <> 'closed' AND created_at < :b ORDER BY {_RANK}, due_at NULLS LAST",
     is_state=True, people=True)  # fmt: skip
_add("pg", "audit_findings", "Findings of the period", "Finding|Title|Severity|Expected|Found|Cause|Impact|Response|Status", "compliance:read", "Findings",
     f"SELECT 'F-' || number, title, severity, expected, actual, cause, impact, response, status FROM findings WHERE created_at < :b AND (created_at >= :a OR status <> 'closed') ORDER BY {_RANK}, number")  # fmt: skip
_add("pg", "remediation_aging", "Age of open findings", "Severity|Up to 30 days|31 to 90 days|Over 90 days|Late|All", "compliance:read", "Findings",
     "SELECT severity, count(*) FILTER (WHERE :now - created_at <= interval '30 days'), count(*) FILTER (WHERE :now - created_at > interval '30 days' AND :now - created_at <= interval '90 days'), "
     f"count(*) FILTER (WHERE :now - created_at > interval '90 days'), count(*) FILTER (WHERE due_at < :now), count(*) FROM findings WHERE status <> 'closed' GROUP BY severity ORDER BY {_RANK}",
     is_state=True, chart="bar")  # fmt: skip
_add("pg", "retests", "Results of retests", "Finding|Title|Result|By|Time|Note", "compliance:read", "History of findings",
     "SELECT 'F-' || f.number, f.title, CASE e.step WHEN 'closed' THEN 'repaired' ELSE 'not repaired' END, e.actor, e.ts, e.details->>'note' FROM finding_events e JOIN findings f ON f.id = e.finding_id "
     "WHERE e.step IN ('closed', 'retest_failed') AND e.ts >= :a AND e.ts < :b ORDER BY e.ts DESC", people=True)  # fmt: skip
_add("pg", "sign_offs", "Sign-offs", "What|Name|Decided by|Time|State", "compliance:read", "Obligations, exceptions, samples and reports",
     "SELECT * FROM (SELECT 'Obligation' AS w, name AS n, data->>'decided_by' AS p, (data->>'decided_at')::timestamptz AS t, status AS s FROM config_records WHERE kind = 'obligation' AND data->>'decided_at' <> '' "
     "UNION ALL SELECT 'Exception', control, decided_by, decided_at, status FROM control_exceptions WHERE decided_at IS NOT NULL UNION ALL SELECT 'Sample', title, reviewed_by, reviewed_at, status FROM audit_samples "
     "WHERE reviewed_at IS NOT NULL UNION ALL SELECT 'Report', title, approved_by, approved_at, status FROM report_runs WHERE approved_at IS NOT NULL) AS x WHERE t >= :a AND t < :b ORDER BY t DESC", people=True)  # fmt: skip
_add("pg", "duties", "Duties to tell authorities", "Case|Recipient|Stage|Clause|Clock from|Deadline|Status|Receipt", "compliance:read", "Duties",
     "SELECT '#' || c.number, d.recipient, d.stage, d.clause, d.clock_from, d.deadline, d.status, d.receipt FROM notification_duties d JOIN cases c ON c.id = d.case_id WHERE d.created_at < :b AND "
     "(d.created_at >= :a OR d.status NOT IN ('sent', 'not_needed')) ORDER BY d.deadline",
     exists="SELECT count(*) FROM config_records WHERE kind = 'obligation' AND status = 'approved'", missing="No obligation is approved, so OriSOC does not know whom to tell.")  # fmt: skip
_add("pg", "duties_missed", "Deadlines that passed", "Case|Recipient|Stage|Deadline|Sent|Status", "compliance:read", "Duties",
     "SELECT '#' || c.number, d.recipient, d.stage, d.deadline, d.sent_at, d.status FROM notification_duties d JOIN cases c ON c.id = d.case_id WHERE d.deadline >= :a AND d.deadline < :b AND "
     "d.status <> 'not_needed' AND (d.sent_at IS NULL OR d.sent_at > d.deadline) AND d.deadline < :now ORDER BY d.deadline")  # fmt: skip
_add("pg", "duty_trail", "Assessments, drafts, approvals and receipts", "Case|Recipient|Stage|Step|By|Time", "compliance:read", "History of duties",
     "SELECT '#' || c.number, d.recipient, d.stage, e.step, e.actor, e.ts FROM duty_events e JOIN notification_duties d ON d.id = e.duty_id JOIN cases c ON c.id = d.case_id WHERE e.ts >= :a AND e.ts < :b "
     "ORDER BY e.ts", people=True)  # fmt: skip
_add("pg", "duty_drafts", "Texts for authorities", "Case|Recipient|Stage|Status|Written by|Approved by|Text", "compliance:read", "Duties",
     "SELECT '#' || c.number, d.recipient, d.stage, d.status, d.drafted_by, d.approved_by, d.draft FROM notification_duties d JOIN cases c ON c.id = d.case_id WHERE d.draft <> '' AND d.created_at < :b "
     "ORDER BY d.deadline", people=True, limits="A text is not sent by OriSOC. A named person sends it and writes down the receipt.")  # fmt: skip
_add("pg", "audits", "Audits", "Audit|Kind|Status|From|Until|Lead", "audits:read", "Audits",
     "SELECT name, data->>'kind', status, data->>'start', data->>'end', data->>'lead' FROM config_records WHERE kind = 'audit' AND created_at < :b ORDER BY created_at DESC", people=True)  # fmt: skip

# --- continuity -----------------------------------------------------------------------------------

_add("pg", "recovery_tests", "Backup, restore and failover tests", "Control|State|What was found|From|Until|By|Reviewed by", "compliance:read", "Results of controls",
     "SELECT control, state, summary, from_ts, to_ts, made_by, reviewed_by FROM control_results WHERE control LIKE 'RES-%%' AND measured_at < :b ORDER BY measured_at DESC",
     exists="SELECT count(*) FROM control_results WHERE control LIKE 'RES-%%'", missing="No backup, restore or failover test was written down. OriSOC cannot see them by itself.")  # fmt: skip
_add("pg", "holds", "Legal holds", "Hold|Reason|Reference|From|Until|Status|Events", "compliance:read", "Legal holds",
     "SELECT name, reason, reference, from_ts, to_ts, status, events FROM legal_holds WHERE created_at < :b ORDER BY created_at DESC")  # fmt: skip
_add("pg", "archives", "Copies that cannot be changed", "Subject|Target|Locked|Until|Made|Checked|Result", "compliance:read", "Archive",
     "SELECT subject, target, CASE WHEN is_locked THEN 'yes' ELSE 'no' END, keep_until, created_at, verified_at, verdict FROM evidence_archives WHERE created_at < :b ORDER BY created_at DESC")  # fmt: skip

# --- privacy -------------------------------------------------------------------------------------

_add("ch", "sensitive_access", "Who read original records", "Time|Who|What|Resource", "audit:read", "Audit log",
     "SELECT ts, actor_email, action, resource FROM {app}.audit_log WHERE ts >= :a AND ts < :b AND action IN ('log.view', 'event.view', 'hold.read', 'ai.log_read', 'referral.read', 'analysis.subject') ORDER BY ts DESC", people=True)  # fmt: skip
_add("ch", "sensitive_data", "Card numbers in the logs", "Source|Records|First|Last", "logs:read", "Events",
     f"SELECT source_name, count(), min(timestamp), max(timestamp) FROM {_EV} WHERE timestamp >= :a AND timestamp < :b AND match(message, '\\\\b(?:4[0-9]{{12}}(?:[0-9]{{3}})?|5[1-5][0-9]{{14}})\\\\b') GROUP BY source_name ORDER BY 2 DESC",
     exists=_RECEIVED, missing=_NOTHING_CAME, limits="Found by their form alone. Some of them can be other numbers.")  # fmt: skip
_add("pg", "processing_locations", "Companies and places that process data", "Company|Service|Data|Place|Owner|Contract", "compliance:read", "Companies",
     "SELECT name, data->>'service', data->>'data', data->>'region', data->>'owner', data->>'contract' FROM config_records WHERE kind = 'third_party' ORDER BY name",
     exists="SELECT count(*) FROM config_records WHERE kind = 'third_party'", missing="No company is written down.", is_state=True)  # fmt: skip
_add("pg", "transfer_approvals", "Providers that may get data", "Provider|Place|Highest class|Purposes|Approved by|Until", "compliance:read", "Rules for AI providers",
     "SELECT p.name, r.region, r.data_class, r.purposes, r.approved_by, r.approved_until FROM ai_providers p LEFT JOIN ai_provider_rules r ON r.provider_id = p.id ORDER BY p.name", is_state=True)  # fmt: skip
_add("ch", "deletions", "How long records are kept", "Source|Kept, days|Oldest record|Newest record", "sources:read", "Events",
     f"SELECT source_name, max(retention_days), min(timestamp), max(timestamp) FROM {_EV} GROUP BY source_name ORDER BY source_name", exists=_RECEIVED, missing=_NOTHING_CAME, is_state=True,
     limits="The database deletes by itself when the days are over. A record that is older than its days is a finding of the control PRV-02.")  # fmt: skip

# --- AI -------------------------------------------------------------------------------------------

_AI = "SELECT count(*) FROM ai_log WHERE ts >= :a AND ts < :b"
_NO_AI = "No language model was asked in this period."
_add("pg", "ai_usage", "Use of language models", "Provider|Model|Here|Purpose|Questions|Failed|Tokens|Cost", "audit:read", "Log of the AI gateway",
     "SELECT provider, model, CASE WHEN is_local THEN 'yes' ELSE 'no' END, purpose, count(*), count(*) FILTER (WHERE outcome <> 'ok'), sum(tokens_in + tokens_out), sum(cost)::float FROM ai_log WHERE ts >= :a AND ts < :b "
     "GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC", exists=_AI, missing=_NO_AI)  # fmt: skip
_add("pg", "ai_egress", "What left and what was stopped", "Provider|Here|Allowed|Stopped|Decision", "audit:read", "Log of the AI gateway",
     "SELECT provider, CASE WHEN is_local THEN 'yes' ELSE 'no' END, count(*) FILTER (WHERE outcome = 'ok'), count(*) FILTER (WHERE outcome <> 'ok'), decision FROM ai_log WHERE ts >= :a AND ts < :b GROUP BY 1, 2, 5 ORDER BY 1",
     exists=_AI, missing=_NO_AI)  # fmt: skip
_add("pg", "ai_failures", "Failures and replacements of models", "Time|Provider|Purpose|Outcome|Failure", "audit:read", "Log of the AI gateway",
     "SELECT ts, provider, purpose, outcome, failure FROM ai_log WHERE ts >= :a AND ts < :b AND outcome <> 'ok' ORDER BY ts DESC", exists=_AI, missing=_NO_AI)  # fmt: skip
_add("pg", "ai_changes", "Prompts and models in use", "Provider|Model|Revision|Prompt|First|Last", "audit:read", "Log of the AI gateway",
     "SELECT provider, model, revision, prompt_version, min(ts), max(ts) FROM ai_log WHERE ts >= :a AND ts < :b GROUP BY 1, 2, 3, 4 ORDER BY 5", exists=_AI, missing=_NO_AI)  # fmt: skip
_add("pg", "ai_corrections", "What people did with drafts", "Kind|Made|Accepted|Changed|Rejected|Waiting", "audit:read", "Drafts of the assistant",
     "SELECT workflow, count(*), count(*) FILTER (WHERE status = 'accepted'), count(*) FILTER (WHERE status = 'edited'), count(*) FILTER (WHERE status = 'rejected'), count(*) FILTER (WHERE status = 'open') "
     "FROM ai_drafts WHERE created_at >= :a AND created_at < :b GROUP BY workflow ORDER BY 2 DESC", exists=_AI, missing=_NO_AI)  # fmt: skip

# --- service, suppliers and changes ----------------------------------------------------------------

_add("pg", "usage", "Use of the service", "Day|Events|Alerts|Cases|Searches|Questions to AI|Users", "sources:read", "Daily use",
     "SELECT day, events, alerts, cases, searches, ai_requests, users FROM usage_daily WHERE day >= :a::date AND day <= :b::date ORDER BY day",
     exists="SELECT count(*) FROM usage_daily", missing="Daily use is counted after the first whole day.")  # fmt: skip
_add("pg", "suppliers", "Suppliers", "Company|Service|Report|Report valid until|Reviewed|Next review", "compliance:read", "Companies",
     "SELECT name, data->>'service', data->>'report', data->>'report_until', data->>'reviewed_at', ((data->>'reviewed_at')::date + (data->>'review_days')::int) FROM config_records WHERE kind = 'third_party' ORDER BY 6 NULLS FIRST",
     exists="SELECT count(*) FROM config_records WHERE kind = 'third_party'", missing="No company is written down.", is_state=True)  # fmt: skip
_add("pg", "external_access", "Keys of programs and partners", "Key|Owner|Purpose|Rights|Made|Ends|Last used|Ended", "users:manage", "API tokens",
     "SELECT name, owner, purpose, permissions, created_at, expires_at, last_used, revoked_at FROM api_tokens WHERE created_at < :b AND (revoked_at IS NULL OR revoked_at >= :a) ORDER BY expires_at NULLS FIRST")  # fmt: skip
_add("ch", "configuration_changes", "Changes of the configuration", "Time|Who|What|Resource|Outcome", "audit:read", "Audit log",
     "SELECT ts, actor_email, action, resource, outcome FROM {app}.audit_log WHERE ts >= :a AND ts < :b AND match(action, '^(detection|source|input|auth|role|user|ai|routing|route|channel|playbook|parser|credential|tenant|list|token|service_levels|compliance|scope|compartment)[._](create|update|delete|save|policy|policy_change|provider_|switch|revoke|publish|rotate)') "
     "ORDER BY ts DESC", people=True)  # fmt: skip
_add("pg", "dependencies", "Software with known weaknesses", "CVE|Title|CVSS|Assets|Used by attackers", "assets:read", "Weaknesses of assets",
     "SELECT cve, max(title), max(cvss)::float, count(DISTINCT asset_id), CASE WHEN bool_or(exploited) THEN 'yes' ELSE '' END FROM asset_vulnerabilities WHERE status = 'open' GROUP BY cve ORDER BY 3 DESC, 4 DESC",
     exists=_VULNS, missing=_NO_VULNS, is_state=True)  # fmt: skip
_add("pg", "report_deliveries", "Reports and what became of them", "Report|Status|Revision|Made by|Made|Approved by|Problem", "reports:read", "Reports",
     "SELECT title, status, revision, made_by, made_at, approved_by, problem FROM report_runs WHERE made_at >= :a AND made_at < :b ORDER BY made_at DESC")  # fmt: skip


# --- what needs more than a query ------------------------------------------------------------------


@_py(
    "duty_roster",
    "Who is on duty",
    "Roster|Person",
    "cases:read",
    "Rosters",
    is_state=True,
    people=True,
)
def _duty(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    found = s.work.duty(p.now)
    return [
        [d["roster"], d["person"] or "nobody"] for d in found
    ], "" if found else "?There is no roster."


@_py(
    "sla_breaches",
    "Steps that came too late",
    "Case|Title|Severity|Step|Target, minutes|Counted, minutes|Assigned to",
    "cases:read",
    "Service levels",
    people=True,
)
def _late(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    if not s.service_levels.levels().is_enabled:
        return [], "?Service levels are off, so nothing says what is late."
    found = s.service_levels.report(p.start, p.end)["late"]
    return [
        [
            f"#{f['number']}",
            f["title"],
            f["severity"],
            f["step"],
            f["target"],
            f["minutes"],
            f["assignee"],
        ]
        for f in found
    ], ""


@_py("sla_steps", "Service levels per step", "Severity|Step|Cases|In time|Late|Still open|Not written down|Target, minutes|Median|90 of 100 within", "cases:read", "Service levels",
     limits="Paused time and, where the calendar says so, time outside working hours does not count.")  # fmt: skip
def _steps(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    rows = s.service_levels.report(p.start, p.end)["rows"]
    keys = (
        "severity",
        "step",
        "cases",
        "in_time",
        "late",
        "running",
        "missing",
        "target",
        "median",
        "p90",
    )
    return (
        [[r[k] for k in keys] for r in rows],
        ""
        if s.service_levels.levels().is_enabled
        else "Service levels are off, so no step has a target.",
    )


@_py("workload_shifts", "Work per shift", "Shift|Alerts raised|Cases opened|Cases closed", "cases:read", "Alerts and cases", chart="bar",
     limits="Shifts of eight hours from 00:00, 08:00 and 16:00 in the time zone of the service levels.")  # fmt: skip
def _shifts(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    from zoneinfo import ZoneInfo

    zone = s.service_levels.levels().calendar.timezone
    counts = {n: [0, 0, 0] for n in ("00 to 08", "08 to 16", "16 to 24")}
    names = list(counts)
    for (hour, number) in s.db.query(
        f"SELECT toHour(created_at, {{z:String}}), count() FROM {s.db.app}.alerts FINAL WHERE created_at >= {{a:DateTime64(3, 'UTC')}} AND created_at < {{b:DateTime64(3, 'UTC')}} GROUP BY 1",
        {"z": zone, "a": p.start, "b": p.end}, account="rw").rows:  # fmt: skip
        counts[names[hour // 8]][0] += number
    for column, place in (("created_at", 1), ("closed_at", 2)):
        for row in s.pg.all(
            f"SELECT {column} AS t FROM cases WHERE {column} >= %s AND {column} < %s",
            [p.start, p.end],
        ):
            counts[names[row["t"].astimezone(ZoneInfo(zone)).hour // 8]][place] += 1
    return [[n, *c] for n, c in counts.items()], ""


@_py(
    "latency",
    "Delay of each stage",
    "Stage|Count|Median, ms|95 of 100 within, ms|99 of 100 within, ms",
    "sources:read",
    "Events, alerts and messages",
    is_state=True,
)
def _latency(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    stages = s.health.latency(24)["stages"]
    return [
        [t["name"], t["count"], t.get("p50_ms"), t.get("p95_ms"), t.get("p99_ms")] for t in stages
    ], "The last 24 hours."


@_py(
    "attack_coverage",
    "ATT&CK coverage by usable records",
    "Technique|Name|Mapped rules|Rules that are on|Tested|State|What is missing",
    "detections:read",
    "Rules and sources",
    is_state=True,
)
def _coverage(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    seen: dict[str, list[Any]] = {}
    for items in s.health.coverage()["techniques"].values():
        for t in items:
            if t["mapped"]:
                seen[t["id"]] = [
                    t["id"],
                    t["name"],
                    t["mapped"],
                    t["rules"],
                    t["tested"],
                    t["state"],
                    t["gap"],
                ]
    return [seen[k] for k in sorted(seen)], "A technique without any rule is not in this list."


@_py(
    "rule_states",
    "State of the rules",
    "State|Rules",
    "detections:read",
    "Rules and sources",
    is_state=True,
    chart="bar",
)
def _states(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    counts = Counter(r.state for r in s.health.rule_states())
    return [[k, n] for k, n in counts.most_common()], ""


@_py(
    "rules_not_working",
    "Rules that cannot work",
    "Rule|State|Why",
    "detections:read",
    "Rules and sources",
    is_state=True,
)
def _broken(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    return [
        [r.name, r.state, r.gap]
        for r in s.health.rule_states()
        if r.is_enabled and r.state != "live" and r.gap
    ], ""


@_py(
    "untested_rules",
    "Rules without a test of their own",
    "Rule|On|State",
    "detections:read",
    "Rules and sources",
    is_state=True,
)
def _untested(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    return [
        [r.name, "yes" if r.is_enabled else "no", r.state]
        for r in s.health.rule_states()
        if not r.is_tested
    ], ""


@_py(
    "affected_detections",
    "Detections that miss something now",
    "Source|Problem|Since|Affected rules",
    "detections:read",
    "Checks of the sources",
    is_state=True,
)
def _affected(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    from app.siem.quality import affected

    rules = s.rules.all()
    return [[q.source_name, q.text, q.since, affected(q, rules)[:10]] for q in s.quality.open()], ""


@_py(
    "config_drift",
    "Settings that differ from the accepted state",
    "Part|Setting|Difference",
    "compliance:read",
    "Accepted configuration",
    is_state=True,
)
def _drift(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    if not s.pg.one("SELECT 1 AS n FROM config_records WHERE kind = 'baseline'"):
        return [], "?Nobody accepted a configuration yet, so there is nothing to compare with."
    return [[d["part"], d["item"], d["change"]] for d in s.drift.differences()], ""


@_py(
    "applicability",
    "Applicability statement",
    "Text|Issuer|Edition|Applies|Why|Owner|Status|Next review",
    "compliance:read",
    "Obligations",
    is_state=True,
)
def _applies(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    rows = []
    for item in s.compliance.obligations.catalog():
        made, text = item["decision"], item["instrument"]
        if made:
            d = made.data
            rows.append(
                [
                    text.name,
                    text.issuer,
                    text.edition,
                    "yes" if d.applies else "no",
                    d.why,
                    d.owner,
                    made.status,
                    d.next_review,
                ]
            )
    return rows, "" if rows else "?Nobody decided yet which texts apply."


@_py(
    "control_matrix",
    "Control matrix",
    "Control|Title|State|Last measured|Exception|Used by",
    "compliance:read",
    "Controls and obligations",
    is_state=True,
)
def _matrix(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    used: dict[str, list[str]] = {}
    for text in s.compliance.assess(p.now):
        for clause in text["clauses"]:
            for part in clause["parts"]:
                used.setdefault(part["control"], []).append(f"{text['name']} {clause['clause']}")
    return [[r["control"].id, r["control"].title, r["state"], r.get("measured_at"), "yes" if r["exception"] else "", used.get(r["control"].id, [])[:6]]
            for r in s.compliance.overview(p.now)["controls"]], ""  # fmt: skip


@_py(
    "top_risks",
    "Largest risks",
    "Risk|Kind|Severity|Since|What is asked",
    "compliance:read",
    "Findings, exceptions and weaknesses",
    is_state=True,
)
def _risks(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    rows = [[r["title"], "Finding", r["severity"], r["created_at"], r["action"] or "Decide what to do"] for r in s.pg.all(
        f"SELECT title, severity, created_at, action FROM findings WHERE status <> 'closed' AND severity IN ('critical', 'high') ORDER BY {_RANK}, created_at LIMIT 10")]  # fmt: skip
    rows += [[f"{r['control']}: {r['risk']}", "Accepted risk", "", r["decided_at"], f"Ends {r['until']:%d %b %Y}"] for r in s.pg.all(
        "SELECT control, risk, decided_at, until FROM control_exceptions WHERE status = 'approved' AND until > %s ORDER BY until LIMIT 10", [p.now])]  # fmt: skip
    rows += [[f"{r['n']} weaknesses that attackers use are open", "Weakness", "critical", r["t"], "Repair them first"] for r in s.pg.all(
        "SELECT count(*) AS n, min(found_at) AS t FROM asset_vulnerabilities WHERE status = 'open' AND exploited") if r["n"]]  # fmt: skip
    return rows, ""


@_py(
    "decisions",
    "Decisions that are needed",
    "Decision|Waiting for|Since",
    "compliance:read",
    "Obligations, exceptions, actions and reports",
    is_state=True,
)
def _decisions(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    rows = [[r["w"], r["p"], r["t"]] for r in s.pg.all(
        "SELECT 'Does ' || name || ' apply?' AS w, 'a second person' AS p, updated_at AS t FROM config_records WHERE kind = 'obligation' AND status = 'review' "
        "UNION ALL SELECT 'Accept the risk of ' || control || '?', 'a second person', asked_at FROM control_exceptions WHERE status = 'waiting' "
        "UNION ALL SELECT 'Response: ' || kind || ' on ' || target, 'somebody who may approve', requested_at FROM response_actions WHERE status = 'waiting' ORDER BY 3")]  # fmt: skip
    return rows, ""


@_py(
    "case_timeline",
    "Timeline",
    "Time|What|Events",
    "cases:read",
    "Alerts, evidence and history of the case",
    is_for_case=True,
)
def _timeline(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    return [[t["at"], t["title"], t["count"]] for t in s.cases.detail(p.case_id)["timeline"]], ""


@_py(
    "case_entities",
    "What is affected",
    "Alert|Host|User|Address|First seen|Risk",
    "cases:read alerts:read",
    "Alerts of the case",
    is_for_case=True,
    people=True,
)
def _entities(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    return [
        [a.title, a.host, a.user, a.src_ip, a.first_seen, a.risk_score]
        for a in s.cases.detail(p.case_id)["alerts"]
    ], ""


@_py(
    "case_impact",
    "Impact on the business",
    "System|Importance|Owner|Services",
    "cases:read assets:read",
    "Alerts of the case and the inventory",
    is_for_case=True,
)
def _impact(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    hosts = sorted({a.host for a in s.cases.detail(p.case_id)["alerts"] if a.host})
    known = {
        r["name"].lower(): r
        for r in s.pg.all(
            "SELECT name, criticality, owner, tags FROM assets WHERE lower(name) = ANY(%s)",
            [[h.lower() for h in hosts]],
        )
    }
    rows: list[list[Any]] = [
        [h, k["criticality"], k["owner"], k["tags"]]
        if (k := known.get(h.lower()))
        else [h, "not in the inventory", "", ""]
        for h in hosts
    ]
    return rows, "" if rows else "?No alert of this case names a system."


@_py(
    "custody_state",
    "Integrity of the evidence",
    "Chain|Entries|Result",
    "compliance:read",
    "Chain of custody and audit log",
    is_state=True,
)
def _integrity(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    good, count, broken = s.holds.custody.verify()
    actions, log = s.response.verify(), s.seal.verify()
    sealed = (
        "not sealed yet"
        if not log["checkpoints"]
        else "broken: " + log["problems"][0]["why"]
        if log["problems"]
        else "intact"
    )
    return [["Chain of custody", count, "intact" if good else f"broken at {broken}"],
            ["Steps of response actions", actions.entries, "intact" if actions.is_intact else f"broken at {actions.broken_at}"],
            ["Audit log", log["records"], sealed]], ""  # fmt: skip


@_py(
    "capacity", "Capacity", "Figure|Value", "sources:read", "Daily use and the disks", is_state=True
)
def _capacity(s: Any, p: Period) -> tuple[list[list[Any]], str]:
    return [
        [k.replace("_", " "), v]
        for k, v in s.usage.forecast().items()
        if not isinstance(v, list | dict)
    ], ""


# --- reading ---------------------------------------------------------------------------------------


def _pg(sql: str) -> str:
    for name, ours in ((":case", "%(case)s"), (":now", "%(now)s")):
        sql = sql.replace(name, ours)
    return sql.replace(":a", "%(a)s").replace(":b", "%(b)s")


def _ch(sql: str, s: Any) -> str:
    kind = "DateTime64(3, 'UTC')"
    for name in (":now", ":a", ":b"):
        sql = sql.replace(name, f"{{{name[1:]}:{kind}}}")
    return sql.replace("{app}", s.db.app).replace("{an}", s.db.analytics)


def _ask(engine: str, sql: str, s: Any, period: Period) -> list[list[Any]]:
    values: dict[str, Any] = {"a": period.start, "b": period.end, "now": period.now}
    if engine == "pg":
        text = _pg(sql)
        given = {**values, "case": period.case_id}
        with s.pg.tx() as c:
            # Columns may have the same name, so they are read by their place.
            c.execute("SET LOCAL statement_timeout = '20s'")
            c.execute("SET LOCAL transaction_read_only = on")
            cursor = c.connection.cursor(row_factory=tuple_row)
            cursor.execute(text, {k: v for k, v in given.items() if f"%({k})s" in text})
            return [list(r) for r in cursor.fetchall()]
    # Detection comes first: a report gets few threads, a lower priority and an end.
    limits = " SETTINGS max_execution_time = 30, max_threads = 2, priority = 5"
    return [list(r) for r in s.db.query(_ch(sql, s) + limits, values, account="rw").rows]


def read(
    dataset: Dataset,
    services: Any,
    period: Period,
    permissions: frozenset[Permission],
    limit: int = LIMIT,
) -> Table:
    """One table. A right that is missing, a source that is missing and an empty result look different."""
    table = Table(
        dataset.id, dataset.title, dataset.columns, source=dataset.source, chart=dataset.chart
    )
    lacking = [n for n in dataset.needs if n not in permissions]
    if lacking:
        table.status, table.note = "denied", f"You need the right {', '.join(lacking)} to see this."
        return table
    if dataset.is_for_case and period.case_id is None:
        table.status, table.note = "unknown", "Choose a case for this part."
        return table
    try:
        if dataset.exists and not _ask(dataset.engine, dataset.exists, services, period)[0][0]:
            table.status, table.note = "unknown", dataset.missing
            return table
        note = ""
        if dataset.work:
            rows, note = dataset.work(services, period)
        else:
            cut = "" if "LIMIT 2" in dataset.sql else " LIMIT 20000"
            rows = _ask(dataset.engine, dataset.sql + cut, services, period)
    except AppError as exc:
        logger.warning("dataset_failed", extra={"dataset": dataset.id, "error": exc.message[:300]})
        table.status, table.note = "failed", f"This could not be read: {exc.message}"
        return table
    table.rows, table.total = rows[:limit], len(rows)
    if note.startswith("?"):
        table.status, table.note = "unknown", note[1:]
        return table
    parts = [
        note,
        dataset.limits,
        f"The first {limit:,} of {len(rows):,} rows." if len(rows) > limit else "",
    ]
    table.status, table.note = ("ok" if rows else "nothing"), " ".join(p for p in parts if p)
    if not rows and not table.note:
        table.note = NOTHING
    return table


def since(period: Period) -> timedelta:
    return period.end - period.start
