"""Reads Sigma rules and writes them in the search language of OriSOC.

What cannot be written exactly is reported as a problem, and the rule stays a candidate that
nobody can turn on. It is never made wider to make it fit. docs/DETECTION_ENGINEERING.md has the
list of what is supported.
"""

import hashlib
import re
from collections.abc import Callable
from typing import Any

import yaml
from pydantic import BaseModel

from app.core.errors import BadRequestError
from app.siem.detections import RuleInput, Threshold
from app.siem.query import QueryError, parse_query
from app.siem.rulebook import techniques
from app.siem.schema import FIELDS

MAX_BYTES = 200_000
MAX_RULES = 200
MAX_OPTIONS = 60  # of one expression, after everything was written out
KEEP_TEXT = 20_000

# category: (what every event of it has, kinds of logs that can have it)
_CATEGORIES: dict[str, tuple[str, str]] = {
    "process_creation": ("action:process_start", ""),
    "network_connection": ("category:network action:connection_allowed", ""),
    "firewall": ("category:network", ""),
    "dns_query": ("action:dns_query", ""), "dns": ("action:dns_query", ""),
    "file_event": ("action:file_changed", ""), "file_change": ("action:file_changed", ""),
    "file_delete": ("action:file_changed event_code:23,26", "windows"),
    "registry_event": ("action:registry_changed", "windows"),
    "registry_set": ("action:registry_changed event_code:13", "windows"),
    "registry_add": ("action:registry_changed event_code:12", "windows"),
    "image_load": ("action:image_loaded", "windows"),
    "process_access": ("action:process_accessed", "windows"),
    "create_remote_thread": ("action:process_injected", "windows"),
    "webserver": ("action:web_request", ""), "proxy": ("action:web_request", ""),
    "authentication": ("action:logon", ""), "antivirus": ("action:threat_detected", ""),
}  # fmt: skip
_PRODUCTS = {"windows": "windows", "linux": "linux", "aws": "aws_cloudtrail", "gcp": "gcp_audit",
             "azure": "microsoft_cloud", "m365": "microsoft_cloud", "okta": "okta",
             "github": "github_audit", "kubernetes": "kubernetes_audit"}  # fmt: skip
_SERVICES = {
    "security": "fields.channel:Security", "system": "fields.channel:System",
    "application": "fields.channel:Application",
    "sysmon": "fields.channel:*Sysmon*", "powershell": "fields.channel:*PowerShell*",
    "windefend": 'fields.channel:"*Windows Defender*"', "sshd": "process:sshd",
    "sudo": "process:sudo", "cron": "process:cron,crond", "auditd": "", "auth": "",
    "cloudtrail": "", "gcp.audit": "", "audit": "", "okta": "", "kube-apiserver": "",
}  # fmt: skip
_FIELDS = {
    "image": "process_path", "newprocessname": "process_path", "sourceimage": "process_path",
    "exe": "process_path", "commandline": "command_line", "processcommandline": "command_line",
    "user": "user", "computer": "host", "computername": "host",
    "hostname": "host", "eventid": "event_code", "sourceip": "src_ip", "ipaddress": "src_ip",
    "src_ip": "src_ip", "c-ip": "src_ip", "destinationip": "dst_ip", "dst_ip": "dst_ip",
    "sourceport": "src_port", "src_port": "src_port", "destinationport": "dst_port",
    "dst_port": "dst_port", "destinationhostname": "domain", "queryname": "domain",
    "query": "domain", "cs-host": "domain", "r-dns": "domain", "targetfilename": "file_path",
    "targetobject": "file_path", "imageloaded": "file_path", "targetimage": "file_path",
    "details": "command_line", "hashes": "file_hash", "md5": "file_hash", "sha256": "file_hash",
    "cs-method": "http_method", "c-uri": "url", "cs-uri": "url", "cs-uri-query": "url",
    "cs-uri-stem": "url", "sc-status": "http_status", "c-useragent": "user_agent",
    "cs-user-agent": "user_agent", "cs(user-agent)": "user_agent", "sourceipaddress": "src_ip",
    "eventname": "event_code", "operationname": "event_code", "eventtype": "event_code",
}  # fmt: skip
_LEVELS = {"informational": "informational", "low": "low", "medium": "medium", "high": "high",
           "critical": "critical"}  # fmt: skip
_QUIET_MODIFIERS = {"contains", "startswith", "endswith", "all", "windash", "cidr", "exists",
                    "gt", "gte", "lt", "lte"}  # fmt: skip


class Unsupported(ValueError):  # it says what, and is shown as it is
    """A part of the rule that has no exact counterpart."""


class Converted(BaseModel):
    title: str
    source_id: str
    rule: RuleInput | None = None
    problems: list[str] = []  # any of these keeps the rule from being used
    warnings: list[str] = []
    needs: dict[str, str] = {}  # field of the rule: field of OriSOC
    log_source: dict[str, str] = {}
    origin: dict[str, Any] = {}


class _Loader(yaml.SafeLoader):
    """Without references, which let a small file become a huge one."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("References (*name) are not allowed.")
        return super().compose_node(parent, index)


def read(text: str, file_name: str = "") -> list[Converted]:
    """Every rule of a file. One that cannot be used comes back with the reason."""
    if len(text.encode()) > MAX_BYTES:
        raise BadRequestError(f"The file is larger than {MAX_BYTES // 1000} kB.")
    try:
        parts = [p for p in yaml.load_all(text, Loader=_Loader) if p is not None]
    except (yaml.YAMLError, RecursionError) as exc:
        reason = str(exc).splitlines()[0] if str(exc) else "nesting"
        raise BadRequestError(f"This is not a YAML file that can be read: {reason}") from exc
    if not parts or not all(isinstance(p, dict) for p in parts):
        raise BadRequestError("A Sigma rule is a list of names and values with a detection.")
    if len(parts) > MAX_RULES:
        raise BadRequestError(f"Import at most {MAX_RULES} rules at once.")
    texts = re.split(r"(?m)^---\s*$", text) if len(parts) > 1 else [text]
    texts = [t for t in texts if t.strip()]
    whole = len(texts) == len(parts)
    return [_convert(p, texts[i] if whole else text, file_name) for i, p in enumerate(parts)]


def _convert(content: dict[Any, Any], text: str, file_name: str) -> Converted:
    title = " ".join(str(content.get("title") or "Without a title").split())[:120]
    number = str(content.get("id") or "")[:100]
    found = Converted(title=title, source_id=number)
    log = content.get("logsource")
    if isinstance(log, dict):
        found.log_source = {str(k): str(v)[:100] for k, v in log.items()}
    found.origin = {
        "format": "sigma", "id": number, "title": title,
        "revision": str(content.get("modified") or content.get("date") or ""),
        "author": str(content.get("author") or "")[:300],
        "license": str(content.get("license") or "")[:100],
        "status": str(content.get("status") or "")[:40],
        "references": [str(r)[:500] for r in _list(content.get("references"))[:20]],
        "file": file_name[:200], "sha256": hashlib.sha256(text.strip().encode()).hexdigest(),
        "text": text.strip()[:KEEP_TEXT],
    }  # fmt: skip
    try:
        query = _query(content, found)
        parse_query(query)
        level = str(content.get("level") or "medium").lower()
        if level not in _LEVELS:
            raise Unsupported(f"the level {level}")
        if "level" not in content:
            found.warnings.append("The rule names no level, so it is medium.")
        found.rule = RuleInput(
            name=title if len(title) >= 3 else f"Sigma {number or 'rule'}",
            description=" ".join(str(content.get("description") or "").split())[:1000],
            severity=_LEVELS[level],
            is_enabled=False,
            logic=Threshold(type="threshold", query=query, group_by=["host"], threshold=1),
            mitre=_mitre(content, found), sources=_sources(found),
            false_positives="; ".join(str(f) for f in _list(content.get("falsepositives")))[:2000],
            confidence={"stable": 70, "test": 60}.get(str(content.get("status")), 50),
            origin={**found.origin, "warnings": found.warnings},
        )  # fmt: skip
    except (Unsupported, QueryError) as exc:
        found.problems.append(f"Not supported: {exc}")
    except ValueError as exc:
        found.problems.append(f"Not valid: {str(exc).splitlines()[0]}")
    return found


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def _mitre(content: dict[Any, Any], found: Converted) -> list[str]:
    known, names = techniques(), []
    for tag in _list(content.get("tags")):
        if match := re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag).lower()):
            name = match[1].upper()
            names.append(name)
            if name not in known:
                found.warnings.append(f"{name} is not in the ATT&CK list of this version.")
    return list(dict.fromkeys(names))[:10]


def _sources(found: Converted) -> list[str]:
    log = found.log_source
    if kind := _PRODUCTS.get(log.get("product", "").lower()):
        return [kind]
    only = _CATEGORIES.get(log.get("category", "").lower(), ("", ""))[1]
    return [only] if only else []


def _query(content: dict[Any, Any], found: Converted) -> str:
    if "correlation" in content:
        raise Unsupported("correlation of several rules")
    detection = content.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise Unsupported("a rule without a detection and its condition")
    if "timeframe" in detection:
        raise Unsupported("timeframe")
    conditions = _list(detection["condition"])
    if len(conditions) != 1 or not isinstance(conditions[0], str):
        raise Unsupported("several conditions")
    base = _log_source(found)
    names = {str(k): v for k, v in detection.items() if k != "condition"}
    written: dict[str, str] = {}

    def part(name: str) -> str:
        if name not in written:
            written[name] = _selection(names[name], found)
        return written[name]

    expression = _Condition(conditions[0], list(names), part).read()
    return f"{base} {expression}".strip()


def _log_source(found: Converted) -> str:
    log = {k: v.lower() for k, v in found.log_source.items()}
    if unknown := set(log) - {"category", "product", "service", "definition"}:
        raise Unsupported(f"the log source detail {', '.join(sorted(unknown))}")
    if "definition" in log:
        found.warnings.append(f"Needs special logging: {found.log_source['definition'][:100]}")
    parts = []
    if category := log.get("category"):
        if category not in _CATEGORIES:
            raise Unsupported(f"the log category {category}")
        parts.append(_CATEGORIES[category][0])
    if product := log.get("product"):
        if product not in _PRODUCTS:
            raise Unsupported(f"logs of the product {product}")
        parts.append(f"source_type:{_PRODUCTS[product]}")
    if service := log.get("service"):
        if service not in _SERVICES:
            raise Unsupported(f"logs of the service {service}")
        parts.append(_SERVICES[service])
    if not parts:
        raise Unsupported("a rule without a known log source")
    return " ".join(p for p in parts if p)


# --- condition -------------------------------------------------------------------------------


class _Condition:
    """a and not (b or 1 of c_*)"""

    def __init__(self, text: str, names: list[str], part: Callable[[str], str]) -> None:
        if "|" in text:
            raise Unsupported("counting in the condition (|)")
        self.tokens = re.findall(r"\(|\)|[^\s()]+", text)
        if len(self.tokens) > 200:
            raise Unsupported("a condition of this length")
        self.names, self.part, self.at = names, part, 0

    def _next(self) -> str:
        return self.tokens[self.at] if self.at < len(self.tokens) else ""

    def _take(self) -> str:
        self.at += 1
        return self.tokens[self.at - 1] if self.at <= len(self.tokens) else ""

    def read(self) -> str:
        found = self._or()
        if self._next():
            raise Unsupported(f"the condition at {self._next()}")
        return found

    def _or(self) -> str:
        options = [self._and()]
        while self._next().lower() == "or":
            self._take()
            options.append(self._and())
        return _any(options)

    def _and(self) -> str:
        parts = [self._not()]
        while self._next().lower() == "and":
            self._take()
            parts.append(self._not())
        return " ".join(parts)

    def _not(self) -> str:
        if self._next().lower() == "not":
            self._take()
            return f"NOT ( {self._not()} )"
        return self._one()

    def _one(self) -> str:
        word = self._take()
        if word == "(":
            found = self._or()
            if self._take() != ")":
                raise Unsupported("a bracket that is not closed")
            return found
        if word.lower() in ("1", "any", "all") and self._next().lower() == "of":
            self._take()
            wanted = self._take()
            if wanted.lower() == "them":
                names = [n for n in self.names if not n.startswith("_")]
            else:
                pattern = re.compile(".*".join(map(re.escape, wanted.split("*"))))
                names = [n for n in self.names if pattern.fullmatch(n)]
            if not names:
                raise Unsupported(f"the unknown part {wanted}")
            parts = [self.part(n) for n in names]
            return " ".join(parts) if word.lower() == "all" else _any(parts)
        if word not in self.names:
            raise Unsupported(f"the unknown part {word or 'at the end of the condition'}")
        return self.part(word)


def _any(options: list[str]) -> str:
    options = list(dict.fromkeys(options))
    if len(options) > MAX_OPTIONS:
        raise Unsupported(f"more than {MAX_OPTIONS} alternatives")
    return options[0] if len(options) == 1 else f"( {' OR '.join(options)} )"


# --- selections ------------------------------------------------------------------------------


def _selection(value: Any, found: Converted) -> str:
    if isinstance(value, dict):
        if not value:
            raise Unsupported("an empty selection")
        return " ".join(_field(str(k), v, found) for k, v in value.items())
    if isinstance(value, list) and value:
        if all(isinstance(v, dict) for v in value):
            return _any([_selection(v, found) for v in value])
        if all(isinstance(v, str | int) for v in value):
            return _any([_word(v) for v in value])
    if isinstance(value, str | int):
        return _word(value)
    raise Unsupported("a selection of this form")


def _word(value: Any) -> str:
    """A word anywhere in the record, which in Sigma may also be a part of a longer one."""
    text = _pattern(str(value))
    return _quoted(f"*{text.strip('*')}*")


def _field(key: str, value: Any, found: Converted) -> str:
    name, *modifiers = key.split("|")
    modifiers = [m.lower() for m in modifiers]
    if unknown := [m for m in modifiers if m not in _QUIET_MODIFIERS]:
        # "re", "base64offset", "cased" and others. Without them the rule would find more.
        raise Unsupported(f"the modifier {', '.join(unknown)} of {name}")
    if not name:
        raise Unsupported("a value without a field")
    target = _FIELDS.get(name.lower())
    if name.lower() == "targetusername":
        # Our parsers write the one who signs in to user, and the changed account to target_user.
        target = "user" if found.log_source.get("category") == "authentication" else None
    if name.lower() == "user" and found.log_source.get("product", "").lower() == "windows":
        target = "fields.User"  # with its domain, as rules for Windows expect it
    if target is None:
        target = f"fields.{name}" if re.fullmatch(r"[A-Za-z_][\w.]*", name) else ""
        if not target:
            raise Unsupported(f"the field name {name}")
        note = f"{name} is read as {target}, which only exists when the source sends it."
        if note not in found.warnings:
            found.warnings.append(note)
    if "exists" in modifiers:
        found.needs[name] = target
        return f"{'' if value in (True, 'true', 'yes') else '-'}{target}:*"
    values = value if isinstance(value, list) else [value]
    if not values:
        raise Unsupported(f"{name} without a value")
    if any(isinstance(v, dict | list) for v in values):
        raise Unsupported(f"values of this form in {name}")
    if compare := next((m for m in modifiers if m in ("gt", "gte", "lt", "lte")), ""):
        return _compare(name, target, compare, values, found)
    terms = []
    for one in values:
        for text in _windash(str(one), modifiers) if one is not None else [None]:
            terms.append(_term(name, target, text, modifiers, found))
    if "all" in modifiers:
        return " ".join(f"{t[0]}{t[1]}:{t[2]}" for t in terms)
    plain: dict[str, list[str]] = {}
    alone = []
    for sign, where, text in terms:
        if sign:
            alone.append(f"{sign}{where}:{text}")
        else:
            plain.setdefault(where, []).append(text)
    return _any([f"{where}:{','.join(dict.fromkeys(t))}" for where, t in plain.items()] + alone)


def _compare(name: str, target: str, how: str, values: list[Any], found: Converted) -> str:
    if len(values) != 1 or not str(values[0]).isdigit():
        raise Unsupported(f"a comparison of {name} with something else than one number")
    if target not in FIELDS or FIELDS[target].type != "number":
        raise Unsupported(f"a comparison of {name}, which is not stored as a number")
    found.needs[name] = target
    return f"{target}{ {'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[how] }{values[0]}"


def _windash(value: str, modifiers: list[str]) -> list[str]:
    if "windash" not in modifiers:
        return [value]
    # The first dash of each option can also be a slash.
    return list(dict.fromkeys([value, re.sub(r"(^|\s)-", r"\1/", value),
                               re.sub(r"(^|\s)/", r"\1-", value)]))  # fmt: skip


def _term(
    name: str, target: str, value: str | None, modifiers: list[str], found: Converted
) -> tuple[str, str, str]:
    """Sign, field and value."""
    if value is None or value == "":
        found.needs[name] = target
        return "-", target, "*"
    kind = FIELDS[target].type if target in FIELDS else "word"
    if "cidr" in modifiers:
        if kind != "ip":
            raise Unsupported(f"a network in {name}")
        found.needs[name] = target
        return "", target, value
    text = _pattern(value)
    if "contains" in modifiers:
        text = f"*{text}*"
    elif "startswith" in modifiers:
        text = f"{text}*"
    elif "endswith" in modifiers:
        text = f"*{text}"
    text = re.sub(r"(?<!\\)\*{2,}", "*", text)
    lowered = name.lower()
    # A program at the end of a path. Its name has its own field, which all sources fill.
    program = re.fullmatch(r"\*(?:\\\\|/)([\w.+ -]+)", text)
    if lowered in ("image", "newprocessname", "sourceimage", "exe") and program:
        target, text = "process", program[1].lower()
    elif lowered in ("parentimage", "parentprocessname"):
        if not program:
            raise Unsupported(f"the path of a parent process ({value[:60]}), only its name is kept")
        target, text = "parent_process", program[1].lower()
        found.warnings[:] = [w for w in found.warnings if not w.startswith(f"{name} is read as")]
    elif target == "file_hash" and (match := re.search(r"[0-9a-fA-F]{32,64}", text)):
        text = match[0].lower()  # Sysmon writes SHA256=..., and one hash is kept
        found.warnings.append("One hash of each event is kept, SHA-256 first.")
    elif kind == "number" and not text.isdigit() and text != "*":
        raise Unsupported(f"the pattern {value[:60]} for {name}, which is a number")
    elif target == "user" and "\\" in text:
        raise Unsupported(f"an account with its domain ({value[:60]})")
    found.needs[name] = target
    return "", target, _quoted(text)


def _pattern(value: str) -> str:
    """Sigma writes * and ? for anything, and a backslash in front of one that means itself. The
    result uses \\\\ and \\* for these characters, as inside of quotes."""
    result, i = "", 0
    while i < len(value):
        c, following = value[i], value[i + 1 : i + 2]
        if c == "\\" and following in ("*", "?", "\\"):
            result += {"*": r"\*", "?": "?", "\\": r"\\"}[following]
            i += 2
            continue
        if c == "?":
            raise Unsupported(f"? for one character ({value[:60]})")
        result += {"\\": r"\\", '"': r"\""}.get(c, c)
        i += 1
    return result


def _quoted(text: str) -> str:
    return text if re.fullmatch(r"[\w.*:/@+-]+", text) and not text.startswith("-") else f'"{text}"'
