"""The security half of the rule-based provider: logons, firewalls, threats and alerts."""

import re
from dataclasses import dataclass, replace

from app.ai.mock_language import Period, grain_sql, read_grain, read_period, when
from app.ai.providers import ModelAnswer
from app.siem.schema import SEVERITIES, clean_ip

_TOPIC = re.compile(
    r"\b(log ?[io]ns?|logged (?:in|on)|sign[- ]?ins?|signed in|brute[- ]force|spray\w*|alerts?|"
    r"firewalls?|blocked|denied|source (?:ips?|address(?:es)?)|ips?|ip address(?:es)?|threats?|"
    r"malware|virus(?:es)?|indicators?|iocs?|security|hosts?|computers?|servers?|ports?|"
    r"logs?|log sources?|syslog|powershell|process(?:es)?|privileged?|sudo|lockouts?|"
    r"locked (?:out )?accounts?|accounts? (?:created|locked)|new accounts?|attack\w*|"
    r"suspicious|compromised?|intrusions?|siem|soc|dns|windows|linux|fortigate|palo ?alto|cisco|"
    r"cloudtrail|okta|entra|suricata|bytes|uploaded?|exfiltrat\w+)\b"
)


# "Are we under attack?" has no answer in one number.
_OPEN_QUESTION = re.compile(r"\bunder attack\b|\banything\b|\bgoing on\b|\bcompromised\b|\bsafe\b")


@dataclass(frozen=True)
class Topic:
    alias: str
    label: str
    where: str = ""
    sql: str = "count()"
    note: str = ""


_LOGON = "action = 'logon'"
_TOPICS: tuple[tuple[str, Topic], ...] = (
    (r"(?:failed|failing|unsuccessful|bad|wrong) (?:log ?[io]ns?|sign[- ]?ins?|authentications?|"
     r"passwords?)|(?:log ?[io]n|sign[- ]?in|authentication) failures?|brute[- ]force|spray\w*",
     Topic("failed_logon_count", "Failed logons", f"{_LOGON} AND outcome = 'failure'")),
    (r"(?:successful|succeeded) (?:log ?[io]ns?|sign[- ]?ins?)|who (?:logged|signed) (?:in|on)",
     Topic("successful_logon_count", "Successful logons", f"{_LOGON} AND outcome = 'success'")),
    (r"log ?[io]ns?|sign[- ]?ins?|authentications?", Topic("logon_count", "Logons", _LOGON)),
    (r"(?:blocked|denied|dropped|rejected)(?: (?:connections?|traffic|requests?))?|"
     r"firewall (?:blocks?|denies)",
     Topic("blocked_connection_count", "Blocked connections", "action = 'connection_denied'")),
    (r"(?:known[- ]bad|malicious) (?:addresses|ips?|domains?|traffic|connections?)|indicators?"
     r"(?: matches)?|iocs?|threat intel\w*(?: matches)?",
     Topic("indicator_match_count", "Matches with threat intelligence", "threat_indicator != ''")),
    (r"threats?(?: (?:detected|detections?))?|malware|virus(?:es)?|intrusions?|attacks?",
     Topic("threat_count", "Detected threats", "action = 'threat_detected'",
           note="Threats are detections reported by firewalls, IDS and endpoint products.")),
    (r"(?:accounts?|users?) created|(?:new|created) accounts?",
     Topic("new_account_count", "New accounts", "action = 'account_created'")),
    (r"lockouts?|locked (?:out )?accounts?|accounts? locked",
     Topic("lockout_count", "Account lockouts", "action = 'account_locked'")),
    (r"sudo|privileged? (?:commands?|use|escalations?)|privileges?",
     Topic("privileged_use_count", "Uses of higher privileges", "action = 'privilege_use'")),
    (r"dns(?: (?:queries|requests?))?",
     Topic("dns_query_count", "DNS queries", "action = 'dns_query'")),
    (r"process(?:es)?(?: starts?| started)?|powershell",
     Topic("process_start_count", "Process starts", "action = 'process_start'")),
    (r"bytes(?: sent)?|uploads?|uploaded|data (?:sent|volume)|exfiltrat\w+|outbound traffic",
     Topic("sent_megabytes", "Data sent", "bytes_out > 0", "round(sum(bytes_out) / 1000000, 2)")),
    (r"connections?|firewall(?: events?| logs?)?|network (?:events?|traffic)",
     Topic("connection_count", "Network connections", "category = 'network'")),
    (r"(?:security |log )?(?:events?|logs|records?|messages?)|syslog",
     Topic("security_event_count", "Security events")),
)  # fmt: skip
_ALERTS = Topic("alert_count", "Alerts")

_DIMENSIONS: tuple[tuple[str, str], ...] = (
    (r"(?:source )?(?:countr(?:y|ies))", "src_country"),
    (r"destination (?:ips?|address(?:es)?)", "dst_ip"),
    (r"destination ports?|ports?", "dst_port"),
    (r"destination domains?|domains?", "domain"),
    (r"source (?:ips?|address(?:es)?)|ips?|ip address(?:es)?|address(?:es)?|attackers?", "src_ip"),
    (r"source types?|log types?|products?", "source_type"),
    (r"log sources?|sources?|devices?", "source_name"),
    (r"target (?:users?|accounts?)", "target_user"),
    (r"users?|accounts?|user names?", "user"),
    (r"hosts?|computers?|servers?|machines?", "host"),
    (r"severit(?:y|ies)", "severity"),
    (r"categor(?:y|ies)", "category"),
    (r"actions?", "action"),
    (r"outcomes?|results?", "outcome"),
    (r"process(?:es)?", "process"),
    (r"signatures?|(?:detection )?rules?|polic(?:y|ies)", "rule_name"),
    (r"indicators?", "threat_indicator"),
    (r"status(?:es)?", "status"),
    (r"assignees?|analysts?", "assignee"),
)
_ALERT_COLUMNS = {"severity", "status", "rule_name", "host", "user", "src_ip", "dst_ip", "assignee"}
_PRODUCTS = {
    "windows": "windows", "linux": "linux", "fortigate": "fortigate", "palo alto": "paloalto",
    "paloalto": "paloalto", "cisco": "cisco", "cloudtrail": "aws_cloudtrail", "okta": "okta",
    "aws": "aws_cloudtrail", "entra": "microsoft_cloud", "microsoft 365": "microsoft_cloud",
    "suricata": "suricata",
}  # fmt: skip


@dataclass(frozen=True)
class Slots:
    topic: Topic | None = None
    is_alerts: bool = False
    dimensions: tuple[str, ...] = ()
    filters: tuple[tuple[str, str], ...] = ()
    period: Period | None = None
    grain: str = ""
    top: int | None = None
    recent: bool = False
    distinct: str = ""


def is_security(question: str, earlier: list[str]) -> bool:
    if _TOPIC.search(question.lower()):
        return True
    # "and by user?" belongs to whatever was asked before.
    short = len(question.split()) <= 6
    follows = re.search(r"\b(by|per|only|and|same|what about)\b", question.lower())
    return bool(short and follows and earlier and _TOPIC.search(earlier[-1].lower()))


def parse(question: str) -> Slots:
    text = " " + re.sub(r"\s+", " ", question.lower()).strip(" ?.!") + " "
    filters: dict[str, str] = {}
    for word in re.findall(r"[0-9a-f:.]{7,45}", text):
        if ip := clean_ip(word.rstrip(".")):
            filters["dst_ip" if re.search(rf"\bto {re.escape(word)}", text) else "src_ip"] = ip
            text = text.replace(word, " ")
    for column, pattern in (
        ("user", r"\b(?:for|by|of) (?:the )?user ([\w.@-]{2,60})"),
        ("host", r"\b(?:on|for|from) (?:the )?(?:host|computer|server) ([\w.-]{2,80})"),
    ):
        if match := re.search(pattern, text):
            filters[column] = match[1].strip(".")
            text = text.replace(match[0], " ")
    for word, kind in _PRODUCTS.items():
        if re.search(rf"\b{word}\b", text):
            filters["source_type"] = kind
            text = re.sub(rf"\b{word}\b", " ", text)

    period, text = read_period(text)
    grain, text = read_grain(text)
    top = None
    if match := re.search(r"\b(?:top|latest|last|recent|newest) (\d{1,3})\b", text):
        top = max(1, min(int(match[1]), 200))
    is_alerts = bool(re.search(r"\balerts?\b", text))
    for name in SEVERITIES:
        if re.search(rf"\b{name}\b(?!-)", text):
            filters["severity"] = name
            text = re.sub(rf"\b{name}\b", " ", text)
    if is_alerts and re.search(r"\bopen\b", text):
        filters["status"] = "open"
    recent = bool(re.search(r"\b(?:latest|recent|newest|show me the last)\b", text))

    dimensions: list[str] = []
    distinct = ""
    if match := re.search(r"\bhow many (?:different |distinct |unique )?(hosts?|users?|computers?|"
                          r"source (?:ips?|addresses)|ips?|ip addresses)\b", text):  # fmt: skip
        distinct = {"h": "host", "c": "host", "u": "user"}.get(match[1][0], "src_ip")
        text = text.replace(match[0], " ")
    for pattern, column in _DIMENSIONS:
        grouped = (
            rf"\b(?:by|per|each|every|across|which|what|top|top \d+|and)(?: the)?(?: \d+)?"
            rf"(?: blocked| denied| failed)? "
            rf"(?:{pattern})\b(?! created| locked)"
        )
        if found := re.search(grouped, text):
            dimensions.append(column)
            text = text.replace(found[0], " ", 1)
    topic = _ALERTS if is_alerts else None
    if not is_alerts:
        topic = next((t for pattern, t in _TOPICS if re.search(rf"\b(?:{pattern})\b", text)), None)
    if topic is None and distinct:
        topic = _TOPICS[-1][1]
    if is_alerts:
        dimensions = [d for d in dimensions if d in _ALERT_COLUMNS]
        filters.pop("source_type", None)
    else:
        dimensions = [d for d in dimensions if d not in ("status", "assignee")]
    if _OPEN_QUESTION.search(text):
        topic = None
    return Slots(
        topic=topic, is_alerts=is_alerts, dimensions=tuple(dimensions[:2]),
        filters=tuple(filters.items()), period=period, grain=grain, top=top, recent=recent,
        distinct=distinct,
    )  # fmt: skip


def _clarify(question: str, *options: str) -> ModelAnswer:
    return ModelAnswer(kind="clarification", question=question, options=list(options))


def answer(question: str, earlier: list[str]) -> ModelAnswer:
    slots = parse(question)
    if slots.topic is None and earlier:
        for previous in reversed(earlier):
            before = parse(previous)
            if before.topic:
                slots = replace(
                    slots, topic=before.topic, is_alerts=before.is_alerts,
                    period=slots.period or before.period,
                    dimensions=slots.dimensions or before.dimensions,
                    filters=tuple({**dict(before.filters), **dict(slots.filters)}.items()),
                )  # fmt: skip
                break
    span = slots.period.label if slots.period else "the last 24 hours"
    if slots.topic is None and slots.dimensions:
        name = {"src_ip": "source addresses", "host": "hosts", "user": "users",
                "dst_port": "destination ports"}.get(slots.dimensions[0], "groups")  # fmt: skip
        count = slots.top or 10
        return _clarify(
            f"How should I rank the {name}?", f"Top {count} {name} by failed logons in {span}",
            f"Top {count} {name} by blocked connections in {span}",
            f"Top {count} {name} by security events in {span}",
        )  # fmt: skip
    if slots.topic is None:
        return _clarify(
            "I can look at this from several sides. Where should I start?",
            f"Alerts by severity in {span}", f"Failed logons by source IP in {span}",
            f"Threat intelligence matches by host in {span}",
            f"Security events by severity in {span}",
        )  # fmt: skip
    return _query(slots, slots.topic)


def _query(slots: Slots, topic: Topic) -> ModelAnswer:
    assumptions = [topic.note] if topic.note else []
    period = slots.period
    if period is None:
        period = Period("the last 24 hours", "now() - INTERVAL 24 HOUR")
        assumptions.append("You did not give a period, so I used the last 24 hours.")
    table, clock = ("alerts", "created_at") if slots.is_alerts else ("security_events", "timestamp")
    where = [f"{clock} >= {period.start}"]
    if period.end:
        where.append(f"{clock} < {period.end}")
    if topic.where:
        where.append(topic.where)
    for column, value in slots.filters:
        if value == "open":
            where.append("status IN ('new', 'investigating')")
        else:
            # Values come from strict patterns above, so they hold no quotes.
            where.append(f"{column} = '{value}'")
    if slots.recent and not slots.dimensions and not slots.grain:
        return _recent(slots, topic, table, clock, where, period, assumptions)

    if slots.distinct:
        column = slots.distinct
        names = {"host": "hosts", "user": "users", "src_ip": "source addresses"}
        return ModelAnswer(
            kind="sql",
            sql=f"SELECT uniqExactIf({column}, {column} != '') AS {column}_count FROM {table} "
            f"WHERE {' AND '.join(where)}",
            title=f"Different {names[column]} with {topic.label.lower()}{when(period)}",
            assumptions=assumptions,
        )  # fmt: skip

    where += [f"{d} != {0 if d == 'dst_port' else chr(39) * 2}" for d in slots.dimensions
              if d != "severity"]  # fmt: skip
    select, groups = list(slots.dimensions), list(slots.dimensions)
    readable = " and ".join(_NAMES.get(d, d) for d in slots.dimensions)
    title = topic.label + (f" by {readable}" if readable else "")
    order, limit = f"{topic.alias} DESC", f" LIMIT {slots.top or 20}"
    if slots.grain:
        grain, function = grain_sql(slots.grain, period, clock)
        select.insert(0, f"{function} AS {grain}")
        groups.insert(0, grain)
        order, limit = ", ".join([grain, *slots.dimensions]), ""
        title += f" per {grain}"
    sql = (
        f"SELECT {', '.join([*select, f'{topic.sql} AS {topic.alias}'])} FROM {table} "
        f"WHERE {' AND '.join(where)}"
    )
    if groups:
        sql += f" GROUP BY {', '.join(groups)} ORDER BY {order}{limit}"
    return ModelAnswer(kind="sql", sql=sql, title=title + when(period), assumptions=assumptions)


def _severity(slots: Slots) -> str:
    value = dict(slots.filters).get("severity", "")
    return f"{value} " if value else ""


def _recent(
    slots: Slots, topic: Topic, table: str, clock: str, where: list[str], period: Period,
    assumptions: list[str],
) -> ModelAnswer:  # fmt: skip
    columns = (
        "created_at, severity, status, rule_name, src_ip, user, host, event_count"
        if slots.is_alerts
        else "timestamp, source_type, action, outcome, severity, user, src_ip, dst_ip, host"
    )
    return ModelAnswer(
        kind="sql",
        sql=f"SELECT {columns} FROM {table} WHERE {' AND '.join(where)} "
        f"ORDER BY {clock} DESC LIMIT {slots.top or 20}",
        title=f"Latest {_severity(slots)}{topic.label.lower()}{when(period)}",
        assumptions=assumptions,
    )


_NAMES = {
    "src_ip": "source address", "dst_ip": "destination address", "dst_port": "destination port",
    "source_type": "source type", "source_name": "log source", "rule_name": "rule",
    "target_user": "target user", "src_country": "country", "threat_indicator": "indicator",
}  # fmt: skip
