"""Reads a question: the period, the names and values in it, and the words that say what is wanted.

Only fixed rules are used here. They work without a language model, and they always give the same
result for the same question.
"""

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.ai.soc.model import Period
from app.siem.ioc import extract, refang
from app.siem.query import QueryError, parse_query, simple_terms
from app.siem.rulebook import tactics
from app.siem.schema import SEVERITIES, clean_ip

_NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
            "ten": 10, "twelve": 12, "a": 1, "an": 1}  # fmt: skip
_UNITS = {"minute": 1 / 60, "min": 1 / 60, "hour": 1, "hr": 1, "h": 1, "day": 24, "d": 24,
          "week": 168, "month": 720}  # fmt: skip
_LAST = re.compile(
    r"\b(?:(?:in|over|for|from|during|within) )?(?:the )?(?:last|past|previous) "
    rf"(?:(\d{{1,4}}|{'|'.join(_NUMBERS)})[ -]?)?(minute|min|hour|hr|h|day|d|week|month)s?\b"
)
_SINCE = re.compile(r"\bsince (\d{4}-\d{2}-\d{2})(?:[ t](\d{2}:\d{2}))?\b")
_BETWEEN = re.compile(
    r"\b(?:between|from) (\d{4}-\d{2}-\d{2})(?:[ t](\d{2}:\d{2}))? (?:and|to|until) "
    r"(\d{4}-\d{2}-\d{2})(?:[ t](\d{2}:\d{2}))?\b"
)
_ON = re.compile(r"\bon (\d{4}-\d{2}-\d{2})\b")
_WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_CLOCK = r"(?:(?: at)? (\d{1,2}):(\d{2})(?: ?utc)?)?"
_DAY = re.compile(
    rf"\b(since|on|from)(?: last)? ({'|'.join(_WEEKDAYS)}|yesterday|today|this morning){_CLOCK}"
    r"(?!\S)"
)
_DATE = re.compile(
    rf"\b(since|on|from)(?: the)? (?:(\d{{1,2}})(?:st|nd|rd|th)?(?: of)? "
    rf"({'|'.join(_MONTHS)})[a-z]*|"
    rf"({'|'.join(_MONTHS)})[a-z]* (\d{{1,2}})(?:st|nd|rd|th)?){_CLOCK}(?!\S)"
)
_AT = re.compile(r"\bsince (\d{1,2}):(\d{2})(?: ?utc)?\b")
_AGO = re.compile(rf"\b(\d{{1,3}}|{'|'.join(_NUMBERS)}) (minute|hour|day|week)s? ago\b")
# Words that name a time. When no period was found with them, the answer has to say so.
_TIME_WORDS = re.compile(r"\b(?:since|until|before|after|ago|between|during|\d{1,2}:\d{2})\b")


def _moment(day: str, clock: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(f"{day}T{clock or '00:00'}").replace(tzinfo=UTC)
    except ValueError:
        return None


def _named_day(text: str, now: datetime) -> tuple[Period, str] | None:
    """Since Monday, on Friday, since 20 December, since 8:00, two days ago."""
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = None
    if match := _DAY.search(text):
        word, hour, minute = match[2], match[3], match[4]
        back = {"today": 0, "this morning": 0, "yesterday": 1}.get(word)
        if back is None:
            back = (today.weekday() - _WEEKDAYS.index(word)) % 7
        start = today - timedelta(days=back)
    elif match := _DATE.search(text):
        day, month = match[2] or match[5], match[3] or match[4]
        hour, minute = match[6], match[7]
        for year in (now.year, now.year - 1):
            start = _moment(f"{year}-{_MONTHS.index(month) + 1:02}-{int(day):02}", None)
            if start and start <= now:
                break
    elif match := _AT.search(text):
        start, hour, minute = today, match[1], match[2]
    elif match := _AGO.search(text):
        amount = _NUMBERS.get(match[1], 0) or int(match[1])
        start = now - timedelta(hours=amount * _UNITS[match[2]])
        if match[2] in ("day", "week"):
            start = start.replace(hour=0, minute=0, second=0, microsecond=0)
            end = start + timedelta(days=1)
        else:
            end = now
        return Period(start=start, end=end, label=_span(start, end, now)), text.replace(
            match[0], " ")  # fmt: skip
    if not match or not start:
        return None
    if hour and int(hour) < 24 and int(minute) < 60:
        start += timedelta(hours=int(hour), minutes=int(minute))
        if start > now:  # 23:00, asked in the morning
            start -= timedelta(days=1)
    whole_day = match[0].startswith("on ") and not hour
    end = min(start + timedelta(days=1), now) if whole_day else now
    if end <= start:
        return None
    return Period(start=start, end=end, label=_span(start, end, now)), text.replace(match[0], " ")


def _span(start: datetime, end: datetime, now: datetime) -> str:
    if end == now:
        return f"the time since {start:%Y-%m-%d %H:%M} UTC"
    return f"{start:%A, %Y-%m-%d}"


def read_period(text: str, now: datetime) -> tuple[Period | None, str]:
    """The period in a question, and the question without it. Days begin at midnight UTC."""
    match = _LAST.search(text)
    # "The past week" ends now, but "last week" is the one that ended on Sunday.
    if match and (match[1] or match[2] not in ("week", "month") or "last " not in match[0]):
        amount = _NUMBERS.get(match[1] or "", 0) or int(match[1] or 1)
        hours = min(amount * _UNITS[match[2]], 24 * 730)
        unit = {"min": "minute", "hr": "hour", "h": "hour", "d": "day"}.get(match[2], match[2])
        label = f"the last {amount} {unit}s" if amount > 1 else f"the last {unit}"
        found = Period(start=now - timedelta(hours=hours), end=now, label=label)
        return found, text.replace(match[0], " ")
    if (match := _BETWEEN.search(text)) and (start := _moment(match[1], match[2])):
        end = _moment(match[3], match[4])
        if end and not match[4]:
            end += timedelta(days=1)
        if end and end > start:
            label = f"{start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC"
            return Period(start=start, end=end, label=label), text.replace(match[0], " ")
    if (match := _SINCE.search(text)) and (start := _moment(match[1], match[2])) and start < now:
        label = f"the time since {start:%Y-%m-%d %H:%M} UTC"
        return Period(start=start, end=now, label=label), text.replace(match[0], " ")
    if (match := _ON.search(text)) and (start := _moment(match[1], None)):
        found = Period(start=start, end=start + timedelta(days=1), label=f"{start:%Y-%m-%d}")
        return found, text.replace(match[0], " ")
    if found_day := _named_day(text, now):
        return found_day
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week = today - timedelta(days=today.weekday())
    month = today.replace(day=1)
    before = (month - timedelta(days=1)).replace(day=1)
    for words, start, end in (
        ("today", today, now), ("yesterday", today - timedelta(days=1), today),
        ("this week", week, now), ("last week", week - timedelta(days=7), week),
        ("this month", month, now), ("last month", before, month),
        ("tonight", today, now), ("overnight", today - timedelta(hours=6), now),
    ):  # fmt: skip
        if re.search(rf"\b{words}\b", text):
            found = Period(start=start, end=max(end, start + timedelta(minutes=1)), label=words)
            return found, re.sub(rf"\b{words}\b", " ", text)
    return None, text


_UUID = re.compile(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")
_CASE = re.compile(r"\b(?:case|incident)s?(?: number| no\.?)? ?#? ?(\d{1,7})\b")
_CODE = re.compile(r"\bori-[a-z]{4}-\d{3}\b")
_TECHNIQUE = re.compile(r"\bt\d{4}(?:\.\d{3})?\b")
_CVE = re.compile(r"\bcve-\d{4}-\d{4,7}\b")
_USER = re.compile(
    r"\b(?:user|account|username|employee|identity)s? (?:named |called )?[\"']?"
    r"([a-z0-9][\w.$@\\-]{1,99})"
)
_HOST = re.compile(
    r"\b(?:host|computer|server|machine|endpoint|workstation|device|laptop|asset)s? "
    r"(?:named |called )?[\"']?([a-z0-9][\w.-]{1,99})"
)
_QUERY = re.compile(r"(?:^|\s)-?[a-z_][\w.]*(?::|>=|<=|!=)[^\s]")
# Words that follow "user" or "host" without being a name.
_NOT_NAMES = frozenset(re.findall(r"\S+", """
    is are was were be been has have had did does do can could will would may might must should
    and or of on in to for from by with at as that who which what where when why how the a an
    this these those it its their his her activity activities behavior behaviour behaviors
    account accounts risk risks login logins logon logons names name list lists most more less
    involved affected associated related suspicious risky logged signed connected created locked
    changed deleted added failed if any all each every per not no yes recently analysis
    assessment inventory group groups system systems management access accessed used using doing
    done show shows please needs need exposed compromised attacked targeted
"""))  # fmt: skip

_TACTIC_WORDS: tuple[tuple[str, str], ...] = (
    ("lateral-movement", r"lateral(?:ly)?(?: movement)?|pivot\w*|"
                         r"move(?:d|ment)? between (?:hosts|computers)"),
    ("exfiltration", r"exfiltrat\w*|data (?:theft|leak\w*|loss)|stolen data|steal\w* data"),
    ("credential-access", r"credential (?:access|theft|dump\w*|stuffing)|brute[- ]?forc\w*|"
                          r"password (?:spray\w*|guess\w*)|kerberoast\w*"),
    ("privilege-escalation", r"privileges? escalation|escalat\w+ (?:of )?privileges?|"
                             r"became (?:an )?admin\w*"),
    ("persistence", r"persistence|persist\w*|backdoors?"),
    ("defense-evasion", r"(?:defen[cs]e )?evasion|cover\w* (?:its|their|his|her) tracks|"
                        r"disabl\w+ (?:logging|antivirus)"),
    ("command-and-control", r"command[- ]and[- ]control|c2|c&c|beacon\w*"),
    ("discovery", r"reconnaissance inside|discovery|enumerat\w*"),
    ("reconnaissance", r"reconnaissance|recon|port scan\w*|scanning"),
    ("initial-access", r"initial access|phish\w*|first way in|how did (?:they|he|she|it) get in"),
    ("execution", r"malicious (?:execution|scripts?|code)|code execution"),
    ("impact", r"ransomware|encrypt\w+ files|wip\w+ (?:data|disks?)|denial of service"),
    ("collection", r"data collection|staging of data|collection"),
)  # fmt: skip


@dataclass
class Reading:
    original: str
    text: str  # lower case, one space between words, without the period
    now: datetime
    period: Period | None = None
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    ids: list[UUID] = field(default_factory=list)
    case_number: int | None = None
    rule_code: str = ""
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    quoted: str = ""  # the first part in quotes, with its own spelling
    unread_time: bool = False  # a time was named that these rules do not understand
    query: str = ""  # the question is, or contains, a search in the search language

    def has(self, pattern: str) -> bool:
        return re.search(rf"\b(?:{pattern})\b", self.text) is not None

    @property
    def indicators(self) -> list[str]:
        return [*self.hashes, *self.urls, *self.ips, *self.domains]

    @property
    def words(self) -> list[str]:
        """Words that could be the name of a user or a computer."""
        found = re.findall(r"[a-z0-9][\w.$-]{1,99}", self.text)
        return [w.strip(".") for w in dict.fromkeys(found) if w not in _NOT_NAMES]

    def period_or(self, hours: float) -> Period:
        return self.period or Period.last(hours, now=self.now)


def read(question: str, now: datetime | None = None) -> Reading:
    now = now or datetime.now(UTC)
    original = " ".join(question.split())
    lower = refang(original).lower().strip(" ?!")
    period, text = read_period(lower, now)
    r = Reading(original=original, text=" ".join(text.split()), now=now, period=period)
    r.unread_time = period is None and _TIME_WORDS.search(text) is not None
    r.ids = [UUID(v) for v in dict.fromkeys(_UUID.findall(lower))]
    if match := _CASE.search(r.text):
        r.case_number = int(match[1])
    if match := _CODE.search(r.text):
        r.rule_code = match[0].upper()
    r.techniques = [t.upper() for t in dict.fromkeys(_TECHNIQUE.findall(r.text))]
    r.cves = [c.upper() for c in dict.fromkeys(_CVE.findall(r.text))]
    r.tactics = [t for t, pattern in _TACTIC_WORDS if r.has(pattern)]
    r.tactics += [t for t, name in tactics().items()
                  if t not in r.tactics and r.has(re.escape(name.lower()))]  # fmt: skip
    r.severities = [s for s in SEVERITIES if r.has(s)]
    if r.has("serious|severe|urgent"):
        r.severities = r.severities or ["high", "critical"]
    if r.has("(?:or|and) (?:higher|above|worse|more)") and r.severities:
        r.severities = list(SEVERITIES[SEVERITIES.index(r.severities[0]) :])

    if match := re.search(r"[\"\u201c']([^\"\u201d']{4,200})[\"\u201d']", original):
        r.quoted = match[1].strip()
    r.query = _search_terms(original, period is not None)
    if r.query:
        return r  # its names are part of the search
    for kind, value in extract(original, private=True, limit=200):
        target = {"ip": r.ips, "domain": r.domains, "url": r.urls, "hash": r.hashes}.get(kind)
        if target is not None:
            target.append(value)
    in_urls = " ".join(r.urls)
    r.domains = [d for d in r.domains if d not in in_urls]
    r.ips = [i for i in r.ips if i not in in_urls]
    for pattern, names in ((_USER, r.users), (_HOST, r.hosts)):
        for name in pattern.findall(r.text):
            clean = name.rsplit("\\", 1)[-1].strip(".'\"")
            if clean and clean not in _NOT_NAMES and not clean_ip(clean):
                names.append(clean.partition("@")[0] if names is r.users else clean)
    r.hosts = [h for h in dict.fromkeys(r.hosts) if h not in r.ips]
    r.users = list(dict.fromkeys(r.users))
    # "server web01.corp.example" is a computer, although it looks like a domain.
    r.domains = [d for d in r.domains if d not in r.hosts]
    return r


def _search_terms(original: str, has_period: bool) -> str:
    """The part of the question that is written in the search language, if there is one."""
    if not _QUERY.search(" " + original.lower()):
        return ""
    words = original
    if not re.match(r"\s*-?[A-Za-z_][\w.]*(?::|[<>!]?=)", words):
        start = _QUERY.search(words.lower())
        words = words[start.start() :] if start else words
    if has_period:
        words = _LAST.sub(" ", words.lower() if words.lower() == words else words)
        words = re.sub(r"(?i)\b(?:in|over|from|during)?\s*(?:the )?(?:last|past) .*$", " ", words)
        words = re.sub(r"(?i)\b(?:today|yesterday|this week|last week)\b.*$", " ", words)
    words = words.strip(" ?.!")
    try:
        terms = parse_query(words)
    except QueryError:
        return ""
    return words if any(t.field for t in simple_terms(terms)) else ""
