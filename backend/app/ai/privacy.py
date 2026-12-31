"""What happens to a text before it goes to a language model outside the organization.

The callers already leave out what the policy forbids and replace the names that they know. This is
the check behind them, at the one place that every request passes, also retries and fallbacks:

1. Values of free-text fields stay here unless the policy shares them. Nobody can foresee what a
   person or a program writes into a message.
2. Names of people, accounts, computers and internal addresses become stand-ins such as account_x1.
   The directory of the tenant says which names there are, and patterns find names in a sentence.
3. The answer gets the names back, so nobody notices.
"""

import ipaddress
import json
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from app.siem.schema import is_public

# Keys whose values people or programs write freely. Compared without case and underscores.
FREE_TEXT = frozenset({
    "message", "commandline", "url", "useragent", "raw", "body", "description", "note", "notes",
    "closingnote", "comment", "comments", "filepath", "processpath", "log", "originalrecord",
})  # fmt: skip
KEPT = "[kept inside]"
DIRECTORY_SECONDS = 300
MIN_NAME = 3
# Words that are also names of accounts or computers somewhere. As stand-ins they confuse a model.
_COMMON = frozenset({
    "admin", "administrator", "root", "system", "guest", "user", "users", "host", "server",
    "network", "local", "localhost", "default", "unknown", "none", "null", "test", "linux",
    "windows", "file", "process", "alert", "case", "event", "events", "internal", "external",
    "high", "medium", "low", "critical", "success", "failure", "logon", "backup", "monitor",
})  # fmt: skip

_ADDRESS = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]|:\w)")
_ADDRESS6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F:]{1,4}(?![\w:])")
_MAC = re.compile(r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])")
_PHONE = re.compile(r"(?<![\w.:-])\+\d{1,3}[ -]?(?:\(?\d{1,4}\)?[ -]?){2,5}\d{2,4}(?![\w.:-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b")
_WORD = r"[A-Za-z0-9][\w.$@-]{1,63}"
# (pattern with the group "name", kind of stand-in)
_IN_SENTENCES = (
    (re.compile(rf"(?i)\b(?:user(?:name)?|account|login|logon|acct|uid|owner|sudo:)\s*"
                rf"(?:name)?\s*[=:]\s*[\"']?(?P<name>{_WORD})"), "account"),
    (re.compile(rf"(?i)\b(?:for|by|from|of) (?:invalid )?(?:user|account) [\"']?(?P<name>{_WORD})"),
     "account"),
    (re.compile(rf"(?i)\bpassword for (?:invalid user )?(?P<name>{_WORD})"), "account"),
    (re.compile(r"(?i)(?:/home/|/Users/|\\Users\\+|\\Documents and Settings\\+)"
                r"(?P<name>[^\\/\s\"']+)"), "account"),
    (re.compile(r"(?<![\w\\])[A-Z][A-Z0-9-]{1,14}\\{1,2}(?P<name>[A-Za-z0-9][\w.$-]{1,63})"),
     "account"),
    (re.compile(r"\\\\{1,2}(?P<name>[A-Za-z0-9][\w.-]{1,62})\\"), "computer"),
    (re.compile(rf"(?i)\b(?:host(?:name)?|computer|workstation|machine|device)(?:name)?\s*[=:]\s*"
                rf"[\"']?(?P<name>{_WORD})"), "computer"),
    # A greeting, a title or a role in front of capitalized words is a person.
    (re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Prof|Dear|Hello|Hi|Regards|Thanks|employee|colleague|manager|"
                r"customer|patient|called|named)\.?,? "
                r"(?P<name>[A-Z][a-z'\u2019-]+(?: [A-Z][a-z'\u2019-]+){0,2})"), "person"),
)  # fmt: skip

_STAND_IN = re.compile(r"\b(?:account|computer|person|address|domain|device|number)_x\d+\b")


@dataclass
class Outbound:
    """The stand-ins of one request."""

    forward: dict[str, str] = field(default_factory=dict)
    originals: dict[str, str] = field(default_factory=dict)
    _counts: dict[str, int] = field(default_factory=dict)

    def stand_in(self, kind: str, value: str) -> str:
        key = value.lower()
        if key not in self.forward:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            # The x tells it from the names that callers give.
            self.forward[key] = f"{kind}_x{self._counts[kind]}"
            self.originals[self.forward[key]] = value
        return self.forward[key]

    def restore(self, text: str) -> str:
        if not self.originals:
            return text

        def back(match: re.Match[str]) -> str:
            value = self.originals.get(match[0])
            # The answer is often JSON, where a backslash has to stay one.
            return match[0] if value is None else json.dumps(value, ensure_ascii=False)[1:-1]

        return _STAND_IN.sub(back, text)


Directory = Callable[[], dict[str, Iterable[str]]]


class OutboundFilter:
    """Knows the names of one tenant. The directory is read again after five minutes."""

    def __init__(self, directory: Directory) -> None:
        self._directory = directory
        self._lock = threading.Lock()
        self._read_at = 0.0
        self._names: dict[str, str] = {}
        self._pattern: re.Pattern[str] | None = None

    def _known(self) -> tuple[re.Pattern[str] | None, dict[str, str]]:
        with self._lock:
            if not self._read_at or time.monotonic() - self._read_at > DIRECTORY_SECONDS:
                names: dict[str, str] = {}
                for kind, values in self._directory().items():
                    for value in values:
                        clean = value.strip().lower()
                        if len(clean) >= MIN_NAME and clean not in _COMMON and not clean.isdigit():
                            names.setdefault(clean, kind)
                ordered = sorted(names, key=len, reverse=True)
                self._pattern = (
                    re.compile(rf"(?<![\w-])(?:{'|'.join(map(re.escape, ordered))})(?![\w-])", re.I)
                    if ordered
                    else None
                )
                self._names, self._read_at = names, time.monotonic()
            return self._pattern, self._names

    def forget(self) -> None:
        self._read_at = 0

    def hide(self, text: str, used: Outbound, *, free_text: bool) -> str:
        """The text as it may leave. JSON keeps its form."""
        if not free_text:
            text = self.without_free_text(text)
        pattern, names = self._known()
        for expression, kind in _IN_SENTENCES:
            text = expression.sub(lambda m, k=kind: self._inside(m, k, used), text)  # type: ignore[misc]
        if pattern:
            text = pattern.sub(lambda m: used.stand_in(names[m[0].lower()], m[0]), text)
        text = _MAC.sub(lambda m: used.stand_in("device", m[0]), text)
        for expression in (_ADDRESS, _ADDRESS6):
            text = expression.sub(
                lambda m: m[0] if is_public(m[0]) or not _is_address(m[0])
                else used.stand_in("address", m[0]), text,
            )  # fmt: skip
        for expression in (_PHONE, _IBAN):
            text = expression.sub(lambda m: used.stand_in("number", m[0]), text)
        return text

    @staticmethod
    def _inside(match: re.Match[str], kind: str, used: Outbound) -> str:
        name = match["name"].rstrip(".")
        if name.lower() in _COMMON or re.fullmatch(r"[a-z]+(?:_[a-z]+)*_x?\d+", name) or (
            name.startswith("[")
        ):  # fmt: skip
            return match[0]
        start = match.start("name") - match.start()
        return match[0][:start] + used.stand_in(kind, name) + match[0][start + len(name) :]

    @classmethod
    def without_free_text(cls, text: str) -> str:
        """Texts are often one JSON object, or a sentence and then one."""
        start = text.find("{")
        if start < 0:
            return text
        try:
            content, length = json.JSONDecoder().raw_decode(text[start:])
        except (ValueError, RecursionError):
            return cls._without_by_pattern(text)
        # The list of tools is written by OriSOC, and a model cannot work without it.
        kept = json.dumps(
            {k: v if k == "tools" else cls._walk({k: v})[k] for k, v in content.items()},
            ensure_ascii=False,
        )
        return text[:start] + kept + cls.without_free_text(text[start + length :])

    @staticmethod
    def _without_by_pattern(text: str) -> str:
        """For JSON that is not complete, such as a cut answer."""
        names = "message|command_line|url|user_agent|raw|description|notes?|comments?|file_path"
        return re.sub(rf'(?i)("(?:{names})"\s*:\s*)"(?:[^"\\]|\\.)*"?', rf'\1"{KEPT}"', text)

    @classmethod
    def _walk(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: KEPT if _is_free(k) and v not in ("", None) and not isinstance(v, bool)
                else cls._walk(v)
                for k, v in value.items()
            }  # fmt: skip
        if isinstance(value, list):
            if table := _table(value):
                columns, rows = table
                free = {i for i, name in enumerate(columns) if _is_free(name)}
                return [columns, *([KEPT if i in free and v else cls._walk(v)
                                    for i, v in enumerate(row)] for row in rows)]  # fmt: skip
            return [cls._walk(v) for v in value]
        if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
            try:  # JSON inside a text, as logs of clouds have it
                return json.dumps(cls._walk(json.loads(value)), ensure_ascii=False)
            except (ValueError, RecursionError):
                return value
        return value


def _is_free(name: Any) -> bool:
    return isinstance(name, str) and re.sub(r"[_\s-]", "", name).lower() in FREE_TEXT


def _table(value: list[Any]) -> tuple[list[str], list[list[Any]]] | None:
    """A list whose first row holds the names of the columns."""
    if len(value) < 2 or not all(isinstance(r, list) for r in value):
        return None
    first = value[0]
    if not first or not all(isinstance(c, str) for c in first):
        return None
    if not all(len(r) == len(first) for r in value[1:]):
        return None
    return first, value[1:]


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
