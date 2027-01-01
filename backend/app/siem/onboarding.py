"""A new log source, step by step: look at samples, check the fields, try it, use it, take it back.

Samples are looked at and never kept: only their sum and what was found stay. A value that is
missing, one that says itself that it is unknown, one that is not valid and one that was made
unreadable on purpose are four different things, and are counted apart.
"""

import hashlib
import ipaddress
import json
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import BadRequestError, ConflictError
from app.services.store import Record, Store
from app.siem.custom import CustomParser, CustomParserDefinition
from app.siem.detections import required_fields
from app.siem.parsers import REGISTRY, parse_time
from app.siem.pipeline import Incoming, Pipeline, Source, split_body
from app.siem.schema import COLUMNS
from app.siem.sources import SourceInput

MAX_LINES = 500
UNKNOWN = {"-", "--", "unknown", "n/a", "na", "null", "none", "undefined", "(null)", "?", "nil"}
_HIDDEN = re.compile(
    r"(\*{3,}|\[(redacted|masked|removed|hidden|card)[^\]]*\]|x{6,}|<redacted>)", re.IGNORECASE
)
WATCHED = (
    "timestamp",
    "host",
    "user",
    "target_user",
    "src_ip",
    "dst_ip",
    "action",
    "outcome",
    "severity",
    "event_code",
    "process",
    "domain",
    "url",
    "file_hash",
)
_ADDRESS = ("src_ip", "dst_ip")
ALSO = {
    "user": ("username", "user_name", "account"),
    "host": ("hostname", "computer"),
    "domain": ("query", "dns"),
    "url": ("uri",),
}
State = Literal["filled", "missing", "unknown", "invalid", "redacted"]


class CheckInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=1_000_000)
    parser: str = Field(default="auto", max_length=60)
    definition: CustomParserDefinition | None = None
    timezone: str = Field(default="UTC", max_length=60)
    expected: list[str] = Field(
        default=["timestamp", "host"], max_length=30
    )  # fields that each record should have


class Onboarding(BaseModel):
    """What is kept about one source on its way."""

    model_config = ConfigDict(extra="forbid")
    settings: SourceInput
    expected: list[str] = []
    sample_sha256: str = ""
    result: dict[str, Any] = {}
    checked_at: datetime | None = None
    accepted: str = ""  # why it goes on although something is missing
    source_id: UUID | None = None
    before: SourceInput | None = None  # the settings of a source that was there already
    promoted_at: datetime | None = None
    promoted_by: str = ""


_PAIR = re.compile(r"(?:^|\s)([\w.-]{1,60})=\"?([^\s\"]*)")


def _flat(record: dict[str, Any], before: str = "") -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in record.items():
        if isinstance(value, dict):
            found |= _flat(value, f"{before}{key}.")
        else:
            found[f"{before}{key}"] = value
    return found


def guess_format(line: str) -> str:
    text = re.sub(r"^<\d{1,3}>", "", line.strip())
    if "CEF:" in text[:200]:
        return "CEF"
    if "LEEF:" in text[:200]:
        return "LEEF"
    start = text.find("{")
    if start >= 0 and text.endswith("}"):
        try:
            json.loads(text[start:])
            return "JSON" if start == 0 else "JSON in syslog"
        except ValueError:
            pass
    if text.startswith("<") and text.endswith(">"):
        return "XML"
    if line.startswith("<") or re.match(r"^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ", text):
        return "syslog"
    if len(re.findall(r"(?:^|\s)[\w.-]+=(?:\"[^\"]*\"|\S*)", text)) >= 3:
        return "key=value"
    return (
        "CSV" if text.count(",") >= 4 or text.count(";") >= 4 or text.count("\t") >= 3 else "text"
    )


def state_of(name: str, value: Any, raw: dict[str, Any]) -> State:
    """Why a field has the value that it has."""
    text = str(value or "").strip()
    if name in _ADDRESS and not text:
        # The record names an address, and what stands there is none.
        half = "src" if name == "src_ip" else "dst"
        for key, other in raw.items():
            if (
                half in key.lower()
                and re.search(r"(^|[_.])(ip|addr|address)$", key.lower())
                and str(other).strip()
            ):
                shown = str(other).strip()
                return (
                    "redacted"
                    if _HIDDEN.search(shown)
                    else "unknown"
                    if shown.lower() in UNKNOWN
                    else "invalid"
                )
        return "missing"
    if not text or text == "0":
        # A parser leaves out what says nothing. The record still shows whether something stood there.
        for key, other in raw.items():
            if key.lower().rpartition(".")[2] in (name, *ALSO.get(name, ())) and (
                shown := str(other).strip()
            ):
                return (
                    "redacted"
                    if _HIDDEN.search(shown)
                    else "unknown"
                    if shown.lower() in UNKNOWN
                    else "missing"
                )
        return "missing"
    if text.lower() in UNKNOWN:
        return "unknown"
    if _HIDDEN.search(text):
        return "redacted"
    if name in _ADDRESS:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return "invalid"
    return "filled"


class OnboardingService:
    def __init__(self, services: Any) -> None:
        self.s = services
        self.store = Store(services.pg, "onboarding", Onboarding, "new source")

    def _pipeline(self, data: CheckInput) -> tuple[Pipeline, str]:
        runtime = self.s.pipeline
        runtime.refresh()
        pipeline = Pipeline("test")
        pipeline.custom = dict(runtime.pipeline.custom)
        parser = data.parser
        if data.definition:
            parser = "test_parser"
            pipeline.custom[parser] = CustomParser(parser, data.definition)
        elif parser != "auto" and parser not in REGISTRY and parser not in pipeline.custom:
            raise BadRequestError(f"There is no parser named {parser}.")
        return pipeline, parser

    def check(self, data: CheckInput) -> dict[str, Any]:
        """Reads samples without keeping them, and says what every field would be."""
        pipeline, parser = self._pipeline(data)
        lines = [r for r in split_body(data.text.encode()) if not isinstance(r, str) or r.strip()][
            :MAX_LINES
        ]
        if not lines:
            raise BadRequestError("There is no record in the sample.")
        now = datetime.now(UTC)
        batch = pipeline.process(
            [Incoming(r, now, source=Source("Test", parser, data.timezone)) for r in lines],
            UUID(int=0),
        )
        rows = [dict(zip(COLUMNS, r, strict=True)) for r in batch.rows]
        rows = [r for r in rows if r["fields"].get("repeat", "1") == "1"]  # records, not events
        states: dict[str, Counter[str]] = {name: Counter() for name in WATCHED}
        no_time, future, offsets = 0, 0, []
        for number, row in enumerate(rows):
            item = lines[number] if len(lines) == len(rows) else ""
            raw = {
                **(_flat(item) if isinstance(item, dict) else dict(_PAIR.findall(item))),
                **(row.get("fields") or {}),
            }
            for name in WATCHED[1:]:
                states[name][state_of(name, row.get(name), raw)] += 1
            at = row["timestamp"]
            at = at if at.tzinfo else at.replace(tzinfo=UTC)
            # A record without a time gets that of its receipt, and so does one whose time cannot be.
            odd = parse_time(raw.get("original_timestamp"))
            own = odd is not None or abs((now - at).total_seconds()) > 0.001
            at = odd or at
            no_time += not own
            future += own and (at - now).total_seconds() > 120
            states["timestamp"]["invalid" if odd else "filled" if own else "missing"] += 1
            if own:
                offsets.append(round((now - at).total_seconds()))
        unread = sum(r["parse_status"] == "failed" for r in rows)
        filled = {n for n, c in states.items() if c["filled"] and n != "timestamp"}
        types = sorted({r["source_type"] for r in rows})
        works: list[dict[str, Any]] = []
        lacks: list[dict[str, Any]] = []
        for rule in self.s.rules.all():
            if not rule.is_enabled or (rule.sources and not set(rule.sources) & set(types)):
                continue
            missing = sorted(
                set(required_fields(rule.logic))
                - filled
                - {"source_type", "source_name", "category", "message"}
            )
            if rule.sources:
                (lacks if missing else works).append(
                    {"rule": rule.code or rule.name, "name": rule.name, "missing": missing}
                )
        problems = []
        if unread:
            problems.append(
                f"{unread} of {len(rows)} records cannot be read. Choose another parser, or write one for this format."
            )
        if no_time:
            problems.append(
                f"{no_time} records have no time of their own. They get the time of their receipt."
            )
        if future:
            problems.append(
                f"{future} records come from the future. The time zone is probably wrong."
            )
        for name in data.expected:
            count = states.get(name, Counter())
            if name not in states:
                problems.append(f"{name} is not a field that is watched.")
            elif count["filled"] < len(rows):
                rest = ", ".join(f"{n} {s}" for s, n in count.most_common() if s != "filled")
                problems.append(
                    f"{name} is filled in {count['filled']} of {len(rows)} records ({rest})."
                )
        hidden = {"event_id", "received_at", "collector", "source_name", "retention_days"}
        return {
            "records": len(rows), "read": len(rows) - unread, "formats": dict(Counter(guess_format(r) if isinstance(r, str) else "JSON" for r in lines).most_common()), "source_types": types,
            "products": sorted({f"{r['vendor']} {r['product']}".strip() for r in rows if r["vendor"]}), "fields": {n: dict(c) for n, c in states.items()},
            "times": {"without": no_time, "future": future, "newest_seconds_ago": min(offsets, default=None), "oldest_seconds_ago": max(offsets, default=None), "timezone": data.timezone},
            "preview": [{k: v for k, v in r.items() if k not in hidden and v not in ("", 0, {}, None)} for r in rows[:10]], "problems": problems,
            "detections": {"work": works[:50], "work_count": len(works), "lack_fields": lacks[:50], "lack_count": len(lacks)},
            "is_ready": not unread and not future and all(states[n]["filled"] == len(rows) for n in data.expected if n in states),
            "sample_sha256": hashlib.sha256(data.text.encode()).hexdigest(),
        }  # fmt: skip

    # --- the way of one source --------------------------------------------------------------------

    def begin(
        self, settings: SourceInput, actor: str, source_id: UUID | None = None
    ) -> Record[Onboarding]:
        before = None
        if source_id:
            old = self.s.sources.get(source_id)
            before = SourceInput(**old.model_dump(include=set(SourceInput.model_fields)))
        return self.store.create(
            settings.name,
            Onboarding(settings=settings, source_id=source_id, before=before),
            actor,
            status="draft",
        )

    def keep_check(self, record_id: UUID, data: CheckInput, actor: str) -> Record[Onboarding]:
        record = self.store.get(record_id)
        if record.status not in ("draft", "checked"):
            raise ConflictError("This source is in use already.")
        if data.definition:
            raise BadRequestError("Save the parser first, so that the source can use it.")
        result = self.check(data)
        result.pop("preview")  # the content of the sample does not stay here
        settings = record.data.settings.model_copy(
            update={"parser": data.parser, "timezone": data.timezone}
        )
        made = record.data.model_copy(
            update={
                "settings": settings,
                "expected": data.expected,
                "result": result,
                "sample_sha256": result["sample_sha256"],
                "checked_at": datetime.now(UTC),
            }
        )
        return self.store.update(
            record_id, record.name, made, actor, status="checked", change="checked"
        )

    def promote(self, record_id: UUID, accepted: str, actor: str) -> tuple[Record[Onboarding], str]:
        """Puts the source into use. Returns the key of a source that sends over HTTP."""
        record = self.store.get(record_id)
        data = record.data
        if record.status != "checked":
            raise ConflictError("Check samples of this source first.")
        if not data.result.get("is_ready") and len(accepted.strip()) < 10:
            raise ConflictError(
                f"{(data.result.get('problems') or ['The samples are not in order.'])[0]} Say why it goes on anyway."
            )
        key = ""
        if data.source_id:
            self.s.sources.update(data.source_id, data.settings, actor)
            source_id = data.source_id
        else:
            created = self.s.sources.create(data.settings, actor)
            source_id, key = created.source.id, created.key or ""
        self.s.pipeline.changed()
        made = data.model_copy(
            update={
                "source_id": source_id,
                "accepted": accepted.strip(),
                "promoted_at": datetime.now(UTC),
                "promoted_by": actor,
            }
        )
        return self.store.update(
            record_id, record.name, made, actor, status="in_use", change="promoted"
        ), key

    def watch(self, record_id: UUID) -> dict[str, Any]:
        """What arrived since it is in use, next to what the samples promised."""
        record = self.store.get(record_id)
        since = record.data.promoted_at
        if since is None:
            return {"record": record, "events": 0, "problems": []}
        name = record.data.settings.name
        row = self.s.db.query(
            f"SELECT count(), countIf(parse_status = 'failed'), max(received_at) FROM {self.s.db.analytics}.security_events WHERE source_name = {{n:String}} AND received_at >= {{s:DateTime64(3, 'UTC')}}",
            {"n": name, "s": since}).rows[0]  # fmt: skip
        problems = [
            {"kind": p.kind, "text": p.text, "since": p.since}
            for p in self.s.quality.open()
            if p.source_name == name
        ]
        return {
            "record": record,
            "events": row[0],
            "unread": row[1],
            "last": row[2] if row[0] else None,
            "problems": problems,
        }

    def roll_back(self, record_id: UUID, why: str, actor: str) -> Record[Onboarding]:
        """An older source gets its settings back, and a new one is turned off. Events that came stay."""
        record = self.store.get(record_id)
        if record.status != "in_use" or record.data.source_id is None:
            raise ConflictError("This source is not in use.")
        settings = record.data.before or record.data.settings.model_copy(
            update={"is_enabled": False}
        )
        self.s.sources.update(record.data.source_id, settings, actor)
        self.s.pipeline.changed()
        return self.store.update(
            record_id,
            record.name,
            record.data.model_copy(update={"accepted": why}),
            actor,
            status="taken_back",
            change="rolled back",
        )
