"""Formats that many vendors share: CEF, LEEF, JSON with common names, and plain syslog."""

import re
from typing import Any

from app.siem import patterns
from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    base,
    flatten,
    parse_time,
    pick,
    register,
    scale,
)  # fmt: skip
from app.siem.schema import ACTIONS, CATEGORIES, FIELDS, OUTCOMES

_WORDS: tuple[tuple[str, str, str], ...] = (
    (r"malware|virus|trojan|ransom|exploit|intrusion|attack|botnet|infected|malicious|suspicious"
     r"|threat|quarantine|phish", "threat", "threat_detected"),
    (r"log ?off|logout|signed? out", "authentication", "logoff"),
    (r"log ?on|log ?in|authenticat|sign[- ]?in", "authentication", "logon"),
    (r"(?:user|account).*(?:created|added)", "identity", "account_created"),
    (r"(?:user|account).*(?:deleted|removed)", "identity", "account_deleted"),
    (r"password.*(?:changed|reset)", "identity", "password_changed"),
    (r"polic(?:y|ies)|config", "configuration", "config_changed"),
    (r"\bdns\b", "dns", "dns_query"),
    (r"connection|traffic|firewall|session", "network", "other"),
)  # fmt: skip
_FAILED = patterns.compile(
    r"(?i)fail|den(?:y|ied)|block|reject|drop|prevent|invalid|quarantin|unsuccessful"
)
_PASSED = patterns.compile(r"(?i)success|allow|accept|permit|pass(?:ed)?\b|granted")


def classify(text: str) -> tuple[str, str]:
    """A careful guess for products without a parser of their own."""
    lower = text.lower()
    for pattern, category, action in _WORDS:
        if patterns.search(pattern, lower):
            return category, action
    return "other", "other"


def outcome_of(*texts: Any) -> str:
    joined = " ".join(str(t) for t in texts if t)
    if _FAILED.search(joined):
        return "failure"
    return "success" if _PASSED.search(joined) else "unknown"


_CEF_KEYS = {
    "src": "src_ip", "dst": "dst_ip", "spt": "src_port", "dpt": "dst_port", "suser": "user",
    "duser": "target_user", "shost": "host", "proto": "protocol", "request": "url",
    "requestMethod": "http_method", "requestClientApplication": "user_agent", "in": "bytes_in",
    "out": "bytes_out", "fname": "file_path", "filePath": "file_path", "fileHash": "file_hash",
    "sproc": "process", "deviceProcessName": "process", "dhost": "domain", "msg": "message",
    "sntdom": "user_domain", "destinationDnsDomain": "domain",
}  # fmt: skip


_CEF_KEY = patterns.compile(r"(?:^|\s)([A-Za-z0-9_.\-\[\]]{1,64})=")


def split_extension(text: str) -> dict[str, str]:
    """CEF extension: values hold spaces, and '=' inside a value is escaped."""
    keys = list(_CEF_KEY.finditer(text))
    pairs = {}
    for index, match in enumerate(keys):
        end = keys[index + 1].start() if index + 1 < len(keys) else len(text)
        value = text[match.end() : end].strip()
        pairs[match[1]] = value.replace("\\=", "=").replace("\\n", "\n").replace("\\\\", "\\")
    # cs1=x cs1Label=Policy becomes Policy=x
    for key in [k for k in pairs if k.endswith("Label") and k[:-5] in pairs]:
        pairs[pairs.pop(key)[:64]] = pairs.pop(key[:-5])
    return pairs


@register
class CefParser(Parser):
    name, title = "cef", "Common Event Format (Kaspersky, Trend Micro, Check Point and others)"
    sample = (
        "<134>Dec 25 10:15:00 ksc01 CEF:0|KasperskyLab|SecurityCenter|14.2|GNRL_EV_VIRUS_FOUND|"
        "Malicious object detected|7|rt=1798193700000 dhost=ws-017 suser=CORP\\\\alice "
        "fname=C:\\\\Temp\\\\invoice.exe act=Quarantined "
        "fileHash=44d88612fea8a8f36de82e1278abb02f"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and "CEF:" in message[:80]

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        start = message.find("CEF:")
        if start < 0:
            return None
        parts = re.split(r"(?<!\\)\|", message[start + 4 :], maxsplit=7)
        if len(parts) < 7:
            return None
        _version, vendor, product, _release, signature, name, severity = parts[:7]
        pairs = split_extension(parts[7]) if len(parts) > 7 else {}
        action = pairs.get("act", "")
        category, kind = classify(f"{name} {pairs.get('cat', '')}")
        event = base(env, self, pairs.get("msg") or name)
        event.update(
            {target: pairs[key] for key, target in _CEF_KEYS.items() if key in pairs},
            source_type=self.name, vendor=vendor.replace("\\|", "|"), product=product,
            event_code=signature, rule_name=name, category=category, action=kind,
            outcome=outcome_of(action, pairs.get("outcome"), name),
            severity=scale(severity, (3, 5, 7, 9)) if severity.strip().isdigit() else severity,
            timestamp=parse_time(pairs.get("rt") or pairs.get("end"), env.zone) or env.timestamp,
            fields={k: v for k, v in pairs.items() if k not in _CEF_KEYS and k not in ("rt", "end")},
        )  # fmt: skip
        if category == "threat" and "dhost" in pairs:
            # For endpoint products the destination host is the infected computer.
            event["host"], event["domain"] = pairs["dhost"], ""
        elif "shost" not in pairs:
            event["host"] = pairs.get("dvchost") or pairs.get("dvc") or env.host or env.sender
        if category == "network" and event["outcome"] != "unknown":
            event["action"] = "connection_" + (
                "denied" if event["outcome"] == "failure" else "allowed"
            )
        return event


_LEEF_KEYS = {
    "src": "src_ip", "dst": "dst_ip", "srcPort": "src_port", "dstPort": "dst_port",
    "usrName": "user", "proto": "protocol", "url": "url", "srcBytes": "bytes_out",
    "dstBytes": "bytes_in", "policy": "rule_name", "identHostName": "host",
}  # fmt: skip


@register
class LeefParser(Parser):
    name, title = "leef", "Log Event Extended Format (IBM QRadar)"
    sample = (
        "<134>Dec 25 10:15:00 proxy01 LEEF:1.0|Example|Proxy|2.1|AccessDenied|src=10.0.5.20\t"
        "dst=198.51.100.23\tdstPort=443\tusrName=alice\tsev=5\taction=blocked"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and "LEEF:" in message[:80]

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        start = message.find("LEEF:")
        if start < 0:
            return None
        body = message[start + 5 :]
        parts = body.split("|", 6 if body.startswith("2") else 5)
        if len(parts) < 6:
            return None
        delimiter = "\t"
        if body.startswith("2") and len(parts) > 6:
            mark = parts[5]
            if re.fullmatch(r"(?:0?x)?[0-9a-fA-F]{2}", mark):
                delimiter = chr(int(mark.lower().removeprefix("0").removeprefix("x"), 16))
            elif mark:
                delimiter = mark
        split = (part.partition("=") for part in parts[-1].split(delimiter))
        pairs = {key.strip(): value.strip() for key, _, value in split if value}
        code = parts[4]
        category, action = classify(f"{code} {pairs.get('cat', '')}")
        event = base(env, self, pairs.get("msg") or code)
        event.update(
            {target: pairs[key] for key, target in _LEEF_KEYS.items() if key in pairs},
            vendor=parts[1], product=parts[2], event_code=code, category=category, action=action,
            outcome=outcome_of(pairs.get("action"), code),
            severity=scale(pairs.get("sev"), (3, 5, 7, 9)),
            timestamp=parse_time(pairs.get("devTime"), env.zone) or env.timestamp,
            fields={k: v for k, v in pairs.items() if k not in _LEEF_KEYS and k != "devTime"},
        )  # fmt: skip
        return event


# Elastic Common Schema names, OCSF names, and the names other tools like to use.
_JSON_KEYS: dict[str, tuple[str, ...]] = {
    "timestamp": ("@timestamp", "timestamp", "time", "eventTime", "event_time", "date", "ts"),
    "host": ("host.name", "host.hostname", "hostname", "computer", "device.hostname", "host"),
    "user": ("user.name", "username", "user", "actor.user.name", "user_name"),
    "target_user": ("user.target.name", "target_user"),
    "src_ip": ("source.ip", "src_ip", "srcip", "client.ip", "client_ip", "remote_addr", "src",
               "src_endpoint.ip"),
    "src_port": ("source.port", "src_port", "srcport", "src_endpoint.port"),
    "dst_ip": ("destination.ip", "dst_ip", "dest_ip", "dstip", "dst", "dst_endpoint.ip"),
    "dst_port": ("destination.port", "dst_port", "dest_port", "dstport", "dst_endpoint.port"),
    "src_country": ("source.geo.country_iso_code", "src_country"),
    "protocol": ("network.transport", "protocol", "proto"),
    "bytes_out": ("source.bytes", "bytes_out", "sent_bytes"),
    "bytes_in": ("destination.bytes", "bytes_in", "received_bytes"),
    "process": ("process.name", "process_name", "process"),
    "process_path": ("process.executable", "process_path"),
    "command_line": ("process.command_line", "command_line", "cmdline"),
    "parent_process": ("process.parent.name", "parent_process"),
    "file_path": ("file.path", "file_path"),
    "file_hash": ("file.hash.sha256", "process.hash.sha256", "file_hash", "sha256", "md5"),
    "domain": ("url.domain", "dns.question.name", "domain"),
    "url": ("url.original", "url.full", "url", "request_uri"),
    "http_method": ("http.request.method", "http_method", "method"),
    "http_status": ("http.response.status_code", "http_status", "status_code"),
    "user_agent": ("user_agent.original", "user_agent"),
    "rule_name": ("rule.name", "rule_name"),
    "event_code": ("event.code", "event_code", "event_id"),
    "message": ("message", "msg", "event.reason", "description"),
    "severity": ("event.severity_name", "log.level", "severity", "level"),
    "vendor": ("observer.vendor", "vendor"),
    "product": ("observer.product", "product", "event.module"),
}  # fmt: skip
_ECS_CATEGORY = {"iam": "identity", "intrusion_detection": "threat", "malware": "threat",
                 "host": "system", "driver": "system", "registry": "configuration",
                 "session": "authentication", "package": "configuration"}  # fmt: skip


@register
class JsonParser(Parser):
    name, title = "json", "JSON with common field names (ECS, or this platform's own names)"
    sample = (
        '{"@timestamp": "2026-12-25T10:15:00Z", "event": {"category": "authentication", '
        '"outcome": "failure"}, "action": "logon", "user": {"name": "alice"}, '
        '"source": {"ip": "203.0.113.45"}, "host": {"name": "crm01"}, "message": "Login failed"}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        event = base(env, self, "")
        for target, paths in _JSON_KEYS.items():
            value = pick(record, *paths)
            if value is not None and not isinstance(value, dict | list):
                event[target] = value
        event["timestamp"] = parse_time(event.get("timestamp"), env.zone) or env.timestamp
        text = str(event.get("message") or "")
        # Homemade logs often name the action {"event": "login_failed"}.
        named = str(pick(record, "action", "event.action") or "")
        if not named and isinstance(record.get("event"), str):
            named = str(record["event"])
        guessed_category, guessed_action = classify(f"{text} {named.replace('_', ' ')}")
        category = pick(record, "category", "event.category")
        category = category[0] if isinstance(category, list) else category
        category = _ECS_CATEGORY.get(str(category), str(category))
        action = named.lower()
        outcome = str(pick(record, "outcome", "event.outcome") or "")
        event.update(
            category=category if category in CATEGORIES else guessed_category,
            action=action if action in ACTIONS else guessed_action,
            outcome=outcome if outcome in OUTCOMES else outcome_of(outcome, f"{text} {named.replace('_', ' ')}"),
        )  # fmt: skip
        used = {path for paths in _JSON_KEYS.values() for path in paths} | set(FIELDS)
        event["fields"] = {k: v for k, v in flatten(record).items() if k not in used}
        if not event["message"]:
            event["message"] = action or "JSON event"
        return event


@register
class SyslogParser(Parser):
    name, title = "syslog", "Any other syslog message"
    sample = "<30>Dec 25 10:15:00 app01 backup[812]: Nightly backup finished in 312 seconds"

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and bool(env.host or env.program)

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        event = base(env, self, message)
        category, _action = classify(message)
        # Only the envelope is certain here, so searches can tell these records apart.
        event.update(parse_status="partial", outcome=outcome_of(message), fields=dict(env.data),
                     category=category if category in ("threat", "authentication") else "system",
                     action="other")  # fmt: skip
        return event
