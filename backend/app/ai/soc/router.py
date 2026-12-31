"""From a question to a plan, by fixed rules.

Each entry says which words lead to which tool. The first one that fits wins, so the order goes
from the most specific to the most general. When nothing fits, a language model may plan instead.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.ai.soc.model import Subject
from app.ai.soc.reading import Reading
from app.siem.query import field_query
from app.siem.schema import is_public


@dataclass
class Call:
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class Plan:
    calls: list[Call] = field(default_factory=list)
    # Instead of calls: what to ask back, with questions that could be meant.
    question: str = ""
    options: list[str] = field(default_factory=list)


_LOGON = r"log ?[io]ns?|logging in|sign[- ]?ins?|signed in|logged (?:in|on)|authentications?"
_THIS = r"this|these|that|those|the|it|its|their|them"

# Words for kinds of events, and the search that finds them.
SEARCHES: tuple[tuple[str, str, str], ...] = (
    (rf"(?:failed|failing|unsuccessful|wrong|bad|denied) (?:{_LOGON}|passwords?)|"
     rf"(?:{_LOGON}) failures?", "Failed logons", "action:logon outcome:failure"),
    (rf"(?:successful|succeeded) (?:{_LOGON})", "Successful logons",
     "action:logon outcome:success"),
    (r"remote desktop|rdp", "Remote desktop", "dst_port:3389"),
    (r"ssh", "SSH connections", "dst_port:22"),
    (r"smb|file shares?", "SMB connections", "dst_port:445"),
    (r"vpn", "VPN events", "vpn"),
    (_LOGON, "Logons", "action:logon"),
    (r"(?:blocked|denied|dropped|rejected) (?:connections?|traffic|requests?)|firewall blocks?",
     "Blocked connections", "action:connection_denied"),
    (r"(?:encoded|hidden|obfuscated) (?:powershell|commands?|scripts?)",
     "Encoded or hidden commands",
     'action:process_start command_line:*-enc*,*frombase64string*,"*-w hidden*"'),
    (r"powershell", "PowerShell", "process:powershell.exe,pwsh.exe"),
    (r"(?:log(?:s|ging)?|audit) (?:was |were )?(?:cleared|deleted|disabled|turned off)|"
     r"cleared logs?", "Cleared or disabled logs", "action:log_cleared,logging_disabled"),
    (r"new (?:user )?accounts?|accounts? (?:that were )?created|created accounts?",
     "New accounts", "action:account_created"),
    (r"deleted accounts?|accounts? deleted", "Deleted accounts", "action:account_deleted"),
    (r"lock(?:ed)?[- ]?outs?|locked accounts?|accounts? locked", "Locked accounts",
     "action:account_locked"),
    (r"password (?:changes?|resets?)|changed passwords?", "Password changes",
     "action:password_changed"),
    (r"group (?:changes?|memberships?|members?)|added to (?:a |the )?groups?", "Group changes",
     "action:group_member_added,group_member_removed"),
    (r"new services?|services? installed|installed services?", "New services",
     "action:service_installed"),
    (r"scheduled tasks?", "Scheduled tasks", "action:task_created"),
    (r"registry", "Registry changes", "action:registry_changed"),
    (r"privileges?|privileged|sudo|admin(?:istrator)? (?:rights|commands?)",
     "Use of higher privileges", "action:privilege_use"),
    (r"malware|virus(?:es)?|trojans?|ransomware|threats?", "Detected threats",
     "action:threat_detected"),
    (r"(?:indicator|ioc|threat intel\w*) (?:matches|hits)|known[- ]bad", "Known indicators",
     "threat_indicator:*"),
    (r"dns(?: (?:queries|requests?|lookups?))?", "DNS queries", "action:dns_query"),
    (r"process(?:es)?|programs? (?:started|that ran)|executions?", "Started programs",
     "action:process_start"),
    (r"(?:config(?:uration)?|settings?|policy) changes?", "Configuration changes",
     "action:config_changed"),
    (r"(?:large |big )?(?:uploads?|transfers?|outbound data)", "Large transfers to the outside",
     "direction:outbound bytes_out>50000000"),
    (r"(?:web|http) requests?|web traffic|websites?", "Web requests", "category:web"),
    (r"database (?:queries|access|activity)|sql queries", "Database activity",
     "category:database"),
    (r"cloud (?:activity|events?|changes?|api calls?)|api calls?", "Cloud activity",
     "category:cloud"),
    (r"(?:changed|deleted|modified) files?|file (?:changes?|access|activity)", "File changes",
     "action:file_changed"),
    (r"usb|removable (?:media|devices?)", "Removable media", "usb"),
    (r"inbound (?:traffic|connections?)", "Inbound connections",
     "direction:inbound category:network"),
    (r"outbound (?:traffic|connections?)", "Outbound connections",
     "direction:outbound category:network"),
    (r"(?:network )?connections?|network traffic|traffic", "Network connections",
     "category:network"),
    (r"events?|logs?|records?|activity|activities", "Events", ""),
)  # fmt: skip
_PRODUCTS = {
    "windows": "source_type:windows", "linux": "source_type:linux", "okta": "source_type:okta",
    "aws": "source_type:aws_cloudtrail", "cloudtrail": "source_type:aws_cloudtrail",
    "azure": "vendor:microsoft", "microsoft 365": "source_type:microsoft_cloud",
    "office 365": "source_type:microsoft_cloud", "palo alto": "source_type:paloalto",
    "cisco": "source_type:cisco", "suricata": "source_type:suricata",
    "fortigate": "source_type:fortigate", "kubernetes": "source_type:kubernetes_audit",
}  # fmt: skip
# Words after "of", "on" or "from" that are not the name of anybody.
_COMMON = frozenset(
    [
        "all",
        "any",
        "our",
        "us",
        "everyone",
        "everybody",
        "everything",
        "today",
        "interest",
        "concern",
        "external",
        "internal",
        "outside",
        "inside",
        "abroad",
        "firewall",
        "firewalls",
        "servers",
        "workstations",
        "endpoints",
        "domain",
        "domains",
        "controllers",
        "network",
        "networks",
        "internet",
        "azure",
        "cloud",
        "web",
        "email",
        "mail",
        "admin",
        "admins",
        "administrators",
        "service",
        "services",
        "addresses",
        "address",
        "foreign",
        "other",
        "others",
        "different",
        "multiple",
        "several",
        "many",
        "new",
        "old",
        "known",
        "unknown",
        "critical",
        "high",
        "medium",
        "low",
        "failed",
        "successful",
    ]
)
_LIST = r"show|list|display|find|search|get|give|which|what|any|are there|see|look (?:for|up)|all"


def _period(r: Reading, s: Subject, hours: float) -> dict[str, Any]:
    if r.period:
        return {"start": r.period.start, "end": r.period.end, "label": r.period.label}
    if s.start and s.end and r.has(_THIS):
        return {"start": s.start, "end": s.end}
    return {"hours": hours}


def target(r: Reading, s: Subject, hours: float = 24) -> dict[str, Any]:
    """What a question is about: something it names, or what the conversation was about."""
    period = _period(r, s, hours)
    if r.case_number:
        return {"case": r.case_number}
    if r.ids:
        return {"alert": r.ids[0]}
    if r.users:
        return {"user": r.users[0], **period}
    if r.hosts:
        return {"host": r.hosts[0], **period}
    if r.ips:
        return {"address": r.ips[0], **period}
    if r.query:
        return {"query": r.query, **period}
    if s.case_id and not r.has("alerts?") and s.values.get("case"):
        return {"case": int(s.values["case"][0])}
    if s.alert_id and not r.has("these|those|all"):
        return {"alert": s.alert_id, "related": r.has("incident|attack|campaign|breach")}
    if s.alert_ids:
        return {"alerts": s.alert_ids[:100], "query": s.query}
    if s.query:
        return {"query": s.query, **period}
    return period


def _named(r: Reading, s: Subject) -> bool:
    return bool(r.case_number or r.ids or r.users or r.hosts or r.ips or r.query or not s.is_empty)


def _entity(r: Reading) -> dict[str, Any] | None:
    for kind, values in (("user", r.users), ("host", r.hosts), ("address", r.ips)):
        if values:
            return {"kind": kind, "value": values[0]}
    return None


def _indicator(r: Reading, s: Subject) -> str:
    """The value that is asked about: from the question, or the suspicious one from before."""
    if r.indicators:
        return r.indicators[0]
    for kind in ("hash", "url", "ip", "domain"):
        values = s.values.get(kind, [])
        # An address outside is more likely the one that somebody calls malicious.
        if values:
            return next((v for v in values if kind != "ip" or is_public(v)), values[0])
    return ""


def search_for(r: Reading) -> tuple[str, str]:
    """A search from words, such as "failed logons of user alice on dc01"."""
    text = r.text
    for name in (*r.users, *r.hosts):
        text = text.replace(name, " ")
    title, query = "", ""
    for pattern, name, terms in SEARCHES:
        if re.search(rf"\b(?:{pattern})\b", text):
            title, query = name, terms
            break
    parts = [query] if query else []
    for word, term in _PRODUCTS.items():
        if re.search(rf"\b{word}\b", text) and term not in parts:
            parts.append(term)
            title = title or f"Events of {word}"
    if r.users:
        parts.append(field_query("user", ",".join(r.users)) if len(r.users) == 1
                     else "user:" + ",".join(r.users))  # fmt: skip
    if r.hosts:
        parts.append("host:" + ",".join(r.hosts))
    for value in r.indicators[:3]:
        parts.append(f'"{value}"')
    if r.severities and not r.has("alerts?"):
        parts.append("severity:" + ",".join(r.severities))
    if re.search(r"\b(?:failed|failures?|denied|unsuccessful)\b", text) and (
        "outcome:" not in query and "denied" not in query and query
    ):
        parts.append("outcome:failure")
    subject = " ".join([*r.users, *r.hosts, *r.indicators[:2]])
    found = " ".join(parts)
    return (f"{title or 'Events'}{f' for {subject}' if subject else ''}", found) if found or title \
        else ("", "")  # fmt: skip


# --- rules -----------------------------------------------------------------------------------

Handler = Callable[[Reading, Subject], Plan | None]


def _pasted(r: Reading, s: Subject) -> Plan | None:
    if len(r.indicators) >= 3 or (len(r.original) > 300 and r.indicators):
        return Plan([Call("extract_indicators", {"text": r.original, "hours": 720})])
    return None


def _query(r: Reading, s: Subject) -> Plan | None:
    if r.query and not r.has("timeline|affected|techniques?|lateral\\w*|tactics?"):
        return Plan([Call("search_events", {"query": r.query, **_period(r, s, 24)})])
    return None


def _rule(r: Reading, s: Subject) -> Plan | None:
    if r.rule_code:
        return Plan([Call("explain_rule", {"rule": r.rule_code})])
    if match := re.search(
        r"\b(?:explain|describe|what does|how does|about) (?:the )?"
        r"(?:detection )?rule (?:named |called )?[\"']?([^\"']{3,100})",
        r.text,
    ):
        name = re.sub(r"\b(?:do|does|work|look for|detect|mean|please)\b", "", match[1])
        return Plan([Call("explain_rule", {"rule": name.strip()})])
    return None


def _briefing(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"briefing|executives?|management (?:report|summary)|for (?:the )?(?:managers?|board|"
             r"ciso|management)|(?:daily|weekly|monthly) (?:report|summary)|shift (?:report|"
             r"handover)|security report|(?:report|summary) (?:of|for) (?:today|the day|the week)|"
             r"what happened (?:today|overnight|this week)?$"):  # fmt: skip
        hours = 720 if r.has("monthly") else 168 if r.has("weekly|executives?|board") else 24
        return Plan([Call("briefing", _period(r, Subject(), hours))])
    return None


def _posture(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"posture|how (?:secure|safe) are we|state of (?:our )?security|security (?:score|"
             r"state|status)|are we (?:secure|safe|under attack)"):  # fmt: skip
        return Plan([Call("posture")])
    return None


def _coverage(r: Reading, s: Subject) -> Plan | None:
    if r.has(
        r"coverage|blind spots?|gaps?|not covered|(?:no|without|missing)(?: an?| any)?"
        r"(?: detection)? rules?"
    ) and r.has(r"att&?ck|mitre|rules?|detections?|techniques?|tactics?"):
        return Plan([Call("attack_coverage", {"tactic": r.tactics[0] if r.tactics else ""})])
    return None


def _timeline(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"time ?lines?|chronolog\w*|sequence of events|order of events|step by step|"
             r"what happened (?:on|to|with|in|before|after|during)"):  # fmt: skip
        return Plan([Call("timeline", {**target(r, s), "related": True})])
    return None


def _tactic(r: Reading, s: Subject) -> Plan | None:
    asks = r.has(r"signs?|indicat\w+|evidence|possible|determine|is there|was there|are there|any|"
                 r"check|do(?:es)?|did|could|whether|detect\w*|hunt\w*|look for|find|show|"
                 r"investigate|assess")  # fmt: skip
    if r.tactics and asks and not r.has("hunt\\w*|rules?"):
        return Plan([Call("assess_tactic", {"tactic": r.tactics[0], **target(r, s, 24)})])
    return None


def _hunt(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"hunt\w*|hypothes[ie]s"):
        technique = r.techniques[0] if r.techniques else ""
        return Plan([Call("hunt", {"topic": r.text[:300], "technique": technique,
                                   **_period(r, Subject(), 168)})])  # fmt: skip
    return None


def _techniques(r: Reading, s: Subject) -> Plan | None:
    if r.techniques:
        return Plan([Call("attack_techniques", {"techniques": r.techniques})])
    if r.has(r"mitre|att&?ck techniques?|att&ck|techniques?|tactics?|ttps?"):
        return Plan([Call("attack_techniques", target(r, s, 168))])
    return None


def _affected(r: Reading, s: Subject) -> Plan | None:
    what = r"hosts?|computers?|endpoints?|servers?|machines?|users?|accounts?|systems?|people"
    if r.has(rf"(?:affected|impacted|involved|compromised|associated|hit|touched|infected)"
             rf"(?: \w+){{0,3}} (?:{what})|(?:{what})(?: \w+){{0,4}} (?:affected|impacted|involved|"
             r"compromised|infected)|who (?:is|was|are|were) (?:affected|involved)|blast radius|"
             r"scope of"):  # fmt: skip
        return Plan([Call("affected", target(r, s, 168))])
    return None


def _case(r: Reading, s: Subject) -> Plan | None:
    this_case = s.values.get("case") and r.has(rf"(?:{_THIS}) (?:case|incident)|incident|case")
    about = r.has(r"summar\w+|recommend\w*|next steps?|what (?:should|can|do) (?:i|we)|explain|"
                  r"investigat\w+|report|describe|tell me|status|analy[sz]e")  # fmt: skip
    if r.case_number or (this_case and about):
        return Plan([Call("summarize_case", target(r, s))])
    if about and s.alert_id and r.has("summar\\w+|recommend\\w*|next steps?") and not r.users:
        whole = r.has("incident|attack|campaign|breach")
        return Plan([Call("summarize_case" if whole else "investigate_alert", target(r, s))])
    if about and s.alert_ids and r.has("incident|recommend\\w*|next steps?|summar\\w+"):
        return Plan([Call("summarize_case", target(r, s))])
    if about and r.has(rf"(?:{_THIS}) (?:case|incident)"):
        return Plan(question="Which case do you mean? Open the case and ask from there, write its "
                    "number, or begin with one of these alerts.")  # fmt: skip
    return None


def _cases(r: Reading, s: Subject) -> Plan | None:
    if r.has(rf"(?:{_LIST}|open|my)(?: \w+){{0,3}} (?:cases|incidents)|^(?:open )?cases$|"
             r"(?:cases|incidents) (?:are )?open"):  # fmt: skip
        return Plan([Call("list_cases", {"status": "all" if r.has("all|closed") else "open"})])
    return None


def _alert(r: Reading, s: Subject) -> Plan | None:
    if r.ids and r.has(r"alerts?|investigat\w+|explain|analy[sz]e|why"):
        deep = r.has(r"investigat\w+|related|analy[sz]e")
        return Plan([Call("investigate_alert" if deep else "explain_alert", {"alert": r.ids[0]})])
    if r.has(rf"(?:{_THIS}) alert") or (
        s.alert_id and r.has(r"why did (?:it|this) (?:fire|trigger)|false positive|explain (?:it|"
                             r"this)|investigate (?:it|this)|related events?")
    ):  # fmt: skip
        chosen = s.alert_id or (s.alert_ids[0] if s.alert_ids else None)
        if chosen is None:
            return Plan(question="Which alert do you mean? Open the alert and ask from there, or "
                        "choose one of these.")  # fmt: skip
        deep = r.has(r"investigat\w+|related|analy[sz]e|dig")
        return Plan([Call("investigate_alert" if deep else "explain_alert", {"alert": chosen})])
    return None


def _chains(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"(?:attack|kill)[- ]?(?:chains?|paths?|stor(?:y|ies))|correlat\w+ alerts?|"
             r"alerts? (?:that )?(?:belong together|are connected|are related)"):  # fmt: skip
        return Plan([Call("attack_chains")])
    return None


def _indicators(r: Reading, s: Subject) -> Plan | None:
    asked = r.has(r"malicious|indicators?|iocs?|reputation|threat intel\w*|known[- ]bad|osint|"
                  r"virus ?total|bad (?:ip|address|domain)|blocklist\w*|associated with (?:this|"
                  r"that) (?:ip|address|domain|hash|url)|(?:this|that) (?:\w+ )?(?:ip|address|"
                  r"domain|hash|url)")  # fmt: skip
    value = _indicator(r, s)
    if value and (asked or (r.indicators and not r.ips) or (r.ips and is_public(r.ips[0]))):
        return Plan([Call("check_indicator", {"value": value, **_period(r, Subject(), 720)})])
    if asked and r.has(r"(?:this|that) (?:\w+ )?(?:ip|address|domain|hash|url)"):
        return Plan(question="Which address, domain or hash do you mean? Write it in the question.")
    return None


def _logons(r: Reading, s: Subject) -> Plan | None:
    if r.has(_LOGON) and r.has(r"suspicious|unusual|strange|anomal\w+|abnormal|risky|malicious|odd"
                               r"|weird|bad|brute[- ]?force\w*"):  # fmt: skip
        return Plan([Call("suspicious_logons", {
            "user": r.users[0] if r.users else "", "host": r.hosts[0] if r.hosts else "",
            **_period(r, Subject(), 24)})])  # fmt: skip
    return None


def _alerts(r: Reading, s: Subject) -> Plan | None:
    if r.has("alerts?|detections") and not r.has("how many|count|number of|per|by|top"):
        entity = _entity(r)
        return Plan([Call("list_alerts", {
            "severity": r.severities, "status": "all" if r.has("all|closed") else "open",
            "value": str(entity["value"]) if entity else (r.indicators or [""])[0],
            **_period(r, Subject(), 168)})])  # fmt: skip
    return None


def _assets(r: Reading, s: Subject) -> Plan | None:
    if r.cves:
        return Plan([Call("assess_assets", {"cve": r.cves[0]})])
    if r.has(r"assets?|vulnerab\w+|cves?|patch\w*|inventory|unpatched"):
        return Plan([Call("assess_assets", {"name": (r.hosts or r.ips or [""])[0]})])
    if r.has("risk\\w*") and (r.hosts or r.ips):
        return Plan(
            [
                Call("assess_assets", {"name": (r.hosts or r.ips)[0]}),
                Call("investigate_entity", {**(_entity(r) or {}), **_period(r, Subject(), 168)}),
            ]
        )
    if r.has(r"(?:risk\w*|exposed|weak\w*) (?:hosts?|computers?|servers?|endpoints?|systems?)"):
        return Plan([Call("assess_assets"), Call("risky_entities", {"kind": "host"})])
    return None


def _risky(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"(?:suspicious|risky|unusual|anomalous|strange|compromised|dangerous) (?:users?|"
             r"accounts?|people|behaviou?rs?|activit\w+|employees?|insiders?)|insider threats?|"
             r"anomal\w+|behav\w+ unusually|(?:users?|accounts?)(?: \w+){0,3} (?:risky?|"
             r"suspicious|unusual|risks?)|ueba") and not (r.users or r.hosts):  # fmt: skip
        kind = "user" if r.has("users?|accounts?|people|employees?|insiders?") else ""
        return Plan([Call("risky_entities", {"kind": kind, **_period(r, Subject(), 168)})])
    return None


def _entity_plan(r: Reading, s: Subject) -> Plan | None:
    entity = _entity(r)
    specific = search_for(r)
    if entity and (r.has(r"investigat\w+|analy[sz]e|suspicious|risk\w*|who is|what (?:do we know|"
                         r"is known|did|has|does)|tell me|compromised|check|look (?:at|into)|about|"
                         r"profile|everything") or specific[0].startswith("Events for")
                   or (not specific[0] and len(r.text.split()) <= 3)):  # fmt: skip
        return Plan([Call("investigate_entity", {**entity, **_period(r, Subject(), 168)})])
    return None


def _sources(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"log sources?|integrations?|connectors?|data sources?|collectors?|stopped sending|"
             r"(?:silent|failing|broken) (?:sources?|inputs?|devices?)|"
             r"parsing (?:errors?|failures?)") and not r.has("by|per|how many events"):  # fmt: skip
        return Plan([Call("log_sources")])
    return None


def _numbers(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"how many|how much|number of|count|top|per|by|most|average|total|trend|over time|"
             r"compare|percent\w*"):  # fmt: skip
        return Plan([Call("ask_data", {"question": r.original[:1000]})])
    return None


def _groups(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"clusters?|group (?:similar|the|these)|similar events|patterns? in|rare events?"):
        query = r.query or search_for(r)[1] or s.query
        return Plan([Call("group_events", {"query": query, **_period(r, s, 24)})])
    return None


def _events(r: Reading, s: Subject) -> Plan | None:
    title, query = search_for(r)
    if not title:
        return None
    if not query:
        if s.query and r.has(f"{_THIS}|more|additional|related"):
            query, title = s.query, "Events of the last answer"
        elif not r.has(_LIST) or not r.period:
            return None
    return Plan([Call("search_events", {"query": query, "title": title,
                                        **_period(r, s, 24)})])  # fmt: skip


def _guide(r: Reading, s: Subject) -> Plan | None:
    if r.has(r"runbooks?|playbooks?|procedures?|lessons learned|our (?:policy|policies|process)|"
             r"how (?:do|should) we"):  # fmt: skip
        return Plan([Call("search_documents", {"topic": r.original[:300]})])
    return None


HANDLERS: tuple[Handler, ...] = (
    _pasted, _query, _guide, _rule, _coverage, _posture, _timeline, _logons, _tactic, _hunt,
    _affected, _briefing, _alert, _techniques, _case, _cases, _chains, _sources, _groups, _alerts,
    _assets, _risky, _indicators, _entity_plan, _numbers, _events,
)  # fmt: skip


def plan(reading: Reading, subject: Subject) -> Plan | None:
    for handler in HANDLERS:
        if found := handler(reading, subject):
            return found
    return None


def unknown_names(r: Reading) -> list[str]:
    """Names in a question that nobody knows here, such as "failed logons of zoe". A search
    leaves them out, and the answer has to say that."""
    known = {n for name in (*r.users, *r.hosts, *r.domains, *r.ips)
             for n in (name, name.partition(".")[0])}  # fmt: skip
    found = []
    for name in re.findall(
        r"\b(?:of|by|for|from|on)(?: user| host)? ([a-z0-9][\w.$-]{1,99})", r.text
    ):
        name = name.strip(".")
        is_word = name in _COMMON or (name in r.words and any(
            re.fullmatch(rf"(?:{p})", name) for p, _, _ in SEARCHES))  # fmt: skip
        if name in r.words and name not in known and name not in _PRODUCTS and not is_word:
            found.append(name)
    return list(dict.fromkeys(found))


def is_named(reading: Reading, subject: Subject) -> bool:
    return _named(reading, subject)


EXAMPLES = (
    "Show me all suspicious login activities from the last 24 hours",
    "Which open alerts are critical?",
    "Which users are risky?",
    "Is there any sign of lateral movement?",
    "Write an executive briefing for the last 7 days",
    "What is the security posture?",
)
