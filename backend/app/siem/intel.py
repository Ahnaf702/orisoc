"""Threat intelligence: OpenCTI and VirusTotal lookups, OpenCTI indicator sync, local lists.

Only the value that is looked up leaves the platform, and never a private address or a name
under an internal domain. Files are not uploaded. Answers are cached to save quota.
"""

import csv
import io
import ipaddress
import json
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol
from urllib.parse import quote, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.errors import AppError, BadRequestError
from app.siem.parsers.base import parse_time
from app.siem.schema import clean_ip, is_public

logger = logging.getLogger("intel")

IndicatorType = Literal["ip", "domain", "hash", "url"]
Verdict = Literal["malicious", "suspicious", "harmless", "unknown"]

_DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)
_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


def classify_value(value: str) -> tuple[IndicatorType, str] | None:
    """The type of a value, and its canonical form."""
    text = value.strip()
    if ip := clean_ip(text):
        return "ip", ip
    lower = text.lower().rstrip(".")
    if _HASH.match(lower):
        return "hash", lower
    if lower.startswith(("http://", "https://")) and urlsplit(text).hostname:
        return "url", text
    if _DOMAIN.match(lower):
        return "domain", lower
    return None


def classify_network(value: str) -> tuple[IndicatorType, str] | None:
    """Block lists also hold networks. Very large ones would match half of the internet."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    if network.prefixlen < (8 if network.version == 4 else 16):
        return None
    single = network.num_addresses == 1
    return "ip", str(network.network_address) if single else str(network)


class IntelResult(BaseModel):
    provider: str
    type: IndicatorType
    value: str
    verdict: Verdict
    score: int = 0  # 0 to 100
    summary: str = ""
    details: dict[str, Any] = {}
    link: str = ""
    looked_up: datetime
    cached: bool = False


class IntelError(Exception):
    """A lookup that did not work. The message is safe to show. `state` says what kind of failure it
    was: quota, denied or unavailable."""

    def __init__(self, message: str, state: str = "unavailable") -> None:
        super().__init__(message)
        self.state = state


class Provider(Protocol):
    name: str
    title: str

    def lookup(self, kind: IndicatorType, value: str) -> IntelResult: ...


class RateLimiter:
    def __init__(self, per_minute: int, per_day: int) -> None:
        self.per_minute, self.per_day = per_minute, per_day
        self._calls: deque[float] = deque()
        self._day = ""
        self._today = 0
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            now, today = time.monotonic(), datetime.now(UTC).date().isoformat()
            if today != self._day:
                self._day, self._today = today, 0
            while self._calls and now - self._calls[0] > 60:
                self._calls.popleft()
            if self._today >= self.per_day:
                raise IntelError("The daily quota for this service is used up.", "quota")
            if len(self._calls) >= self.per_minute:
                wait = int(61 - (now - self._calls[0]))
                raise IntelError(
                    f"The limit per minute is reached. Try again in {wait} seconds.", "quota"
                )
            self._calls.append(now)
            self._today += 1


def _call(send: Any, name: str) -> httpx.Response:
    try:
        response: httpx.Response = send()
    except httpx.TimeoutException as exc:
        raise IntelError(f"{name} did not answer in time.") from exc
    except httpx.HTTPError as exc:
        logger.error("intel_request_failed", extra={"provider": name, "error": repr(exc)})
        raise IntelError(f"{name} could not be reached.") from exc
    if response.status_code in (401, 403):
        raise IntelError(f"{name} refused the key.", "denied")
    if response.status_code == 429:
        raise IntelError(f"The quota of {name} is used up.", "quota")
    return response


def _unknown(provider: Provider, kind: IndicatorType, value: str) -> IntelResult:
    return IntelResult(
        provider=provider.name, type=kind, value=value, verdict="unknown",
        summary=f"{provider.title} does not know this value.", looked_up=datetime.now(UTC),
    )  # fmt: skip


class VirusTotalProvider:
    """VirusTotal API v3. The free public API must not be used in commercial products or
    services; see docs/THREAT_INTELLIGENCE_GUIDE.md."""

    name, title = "virustotal", "VirusTotal"

    def __init__(
        self, settings: IntelSettings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._client = httpx.Client(
            base_url=settings.virustotal_base_url.rstrip("/"),
            headers={"x-apikey": settings.virustotal_api_key.get_secret_value()},
            timeout=20,
            transport=transport,
        )
        self.limiter = RateLimiter(
            settings.virustotal_requests_per_minute, settings.virustotal_requests_per_day
        )

    def lookup(self, kind: IndicatorType, value: str) -> IntelResult:
        import base64

        if kind == "url":
            identifier = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        else:
            identifier = quote(value, safe="")
        path = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}[kind]
        page = {"ip": "ip-address", "domain": "domain", "hash": "file", "url": "url"}[kind]
        self.limiter.take()
        response = _call(lambda: self._client.get(f"/{path}/{identifier}"), self.title)
        now = datetime.now(UTC)
        link = f"https://www.virustotal.com/gui/{page}/{identifier}" if kind != "url" else ""
        if response.status_code == 404:
            return _unknown(self, kind, value)
        if response.status_code != 200:
            raise IntelError(f"VirusTotal answered with HTTP {response.status_code}.")
        try:
            attributes = response.json()["data"]["attributes"]
            stats = {k: int(v) for k, v in attributes["last_analysis_stats"].items()}
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise IntelError("VirusTotal sent an answer that could not be read.") from exc
        bad, odd = stats.get("malicious", 0), stats.get("suspicious", 0)
        # Engines that timed out or do not support the type gave no opinion.
        voted = bad + odd + stats.get("harmless", 0) + stats.get("undetected", 0)
        verdict: Verdict = (
            "malicious" if bad >= 3 else "suspicious" if bad + odd else
            "harmless" if voted else "unknown"
        )  # fmt: skip
        keep = ("country", "as_owner", "asn", "reputation", "registrar", "meaningful_name",
                "type_description", "size", "tags", "creation_date",
                "first_submission_date")  # fmt: skip
        # Three engines are enough to be sure, ten or more give the full score.
        score = 60 + bad * 4 if verdict == "malicious" else bad * 10 + odd * 5
        return IntelResult(
            provider=self.name, type=kind, value=value, verdict=verdict, looked_up=now, link=link,
            score=min(100, score),
            summary=f"{bad} of {voted} engines call it malicious, {odd} suspicious.",
            details={"engines": stats, **{k: attributes[k] for k in keep if attributes.get(k)}},
        )  # fmt: skip


OBSERVABLE_QUERY = """
query OriSOCObservable($filters: FilterGroup) {
  stixCyberObservables(first: 1, filters: $filters) {
    edges { node {
      id entity_type observable_value x_opencti_score x_opencti_description
      objectLabel { value }
      indicators(first: 5) { edges { node { id name revoked valid_until x_opencti_score } } }
      reports(first: 5) { edges { node { id name published } } }
    } }
  }
}
"""
INDICATOR_QUERY = """
query OriSOCIndicators($first: Int, $after: ID, $filters: FilterGroup) {
  indicators(first: $first, after: $after, filters: $filters, orderBy: modified, orderMode: asc) {
    pageInfo { hasNextPage endCursor }
    edges { node {
      id name description pattern pattern_type revoked valid_until modified x_opencti_score
      objectLabel { value }
    } }
  }
}
"""

_STIX = re.compile(
    r"(?P<kind>ipv4-addr|ipv6-addr|domain-name|hostname|url|file)\s*:\s*"
    r"(?P<field>value|hashes\s*\.\s*'?\"?[A-Za-z0-9-]+'?\"?)\s*=\s*'(?P<value>(?:[^'\\]|\\.)*)'"
)


def values_in_pattern(pattern: str) -> list[tuple[IndicatorType, str]]:
    """The values of a STIX pattern that is a plain list of alternatives.

    A pattern that needs several things at once (AND, FOLLOWEDBY, NOT) does not say that each
    part is bad on its own, so it gives nothing."""
    stripped = re.sub(r"'(?:[^'\\]|\\.)*'", "''", pattern)
    if re.search(r"\b(AND|FOLLOWEDBY|NOT|LIKE|MATCHES|ISSUBSET|ISSUPERSET)\b|!=|[<>]", stripped):
        return []
    found = []
    for match in _STIX.finditer(pattern):
        value = re.sub(r"\\(.)", r"\1", match["value"])
        known = classify_value(value) or classify_network(value)
        wanted = {"file": "hash", "url": "url", "domain-name": "domain", "hostname": "domain"}.get(
            match["kind"], "ip"
        )
        if known and known[0] == wanted:
            found.append(known)
    return found


def _filters(*items: dict[str, Any]) -> dict[str, Any]:
    return {"mode": "and", "filters": list(items), "filterGroups": []}


class OpenCTIProvider:
    name, title = "opencti", "OpenCTI"

    def __init__(
        self, settings: IntelSettings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.settings = settings
        self.url = settings.opencti_url.rstrip("/")
        verify: Any = settings.opencti_ca_file or True
        self._client = httpx.Client(
            base_url=self.url,
            headers={"Authorization": f"Bearer {settings.opencti_token.get_secret_value()}"},
            timeout=60,
            transport=transport,
            verify=verify,
        )

    def _graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        response = _call(
            lambda: self._client.post("/graphql", json={"query": query, "variables": variables}),
            self.title,
        )
        try:
            body = response.json()
            errors, data = body.get("errors"), body.get("data")
        except (ValueError, AttributeError) as exc:
            raise IntelError(f"OpenCTI answered with HTTP {response.status_code}.") from exc
        if errors or not isinstance(data, dict):
            first = errors[0] if isinstance(errors, list) and errors else {}
            message = str(first.get("message") or "") if isinstance(first, dict) else ""
            logger.error("opencti_error", extra={"error": message[:300]})
            if "AUTH" in message.upper() or "logged in" in message:
                raise IntelError("OpenCTI refused the token.")
            raise IntelError("OpenCTI could not answer the query.")
        return data

    def lookup(self, kind: IndicatorType, value: str) -> IntelResult:
        keys = ["hashes.MD5", "hashes.SHA-1", "hashes.SHA-256"] if kind == "hash" else ["value"]
        item = {"key": keys, "values": [value], "operator": "eq", "mode": "or"}
        data = self._graphql(OBSERVABLE_QUERY, {"filters": _filters(item)})
        edges = (data.get("stixCyberObservables") or {}).get("edges") or []
        now = datetime.now(UTC)
        if not edges:
            return _unknown(self, kind, value)
        node = edges[0]["node"]
        indicators = [e["node"] for e in (node.get("indicators") or {}).get("edges") or []]
        reports = [e["node"] for e in (node.get("reports") or {}).get("edges") or []]
        active = [i for i in indicators if not i.get("revoked")]
        score = max(int(node.get("x_opencti_score") or 0),
                    *(int(i.get("x_opencti_score") or 0) for i in active), 0)  # fmt: skip
        verdict: Verdict = (
            "malicious" if active and score >= 70 else "suspicious" if active or score >= 50
            else "unknown"
        )  # fmt: skip
        return IntelResult(
            provider=self.name, type=kind, value=value, verdict=verdict, score=min(score, 100),
            summary=f"Known to OpenCTI with score {score}, {len(active)} active indicators and "
            f"{len(reports)} reports.",
            details={
                "labels": [label["value"] for label in node.get("objectLabel") or []],
                "description": str(node.get("x_opencti_description") or "")[:500],
                "indicators": [i["name"] for i in active], "reports": [r["name"] for r in reports],
            },
            link=f"{self.url}/dashboard/observations/observables/{node['id']}", looked_up=now,
        )  # fmt: skip

    def indicators(self, since: datetime | None) -> Iterator["IndicatorRecord"]:
        """Indicators that changed since the last sync, revoked ones included."""
        lowest = self.settings.opencti_min_score
        items = [{"key": ["pattern_type"], "values": ["stix"], "operator": "eq", "mode": "or"}]
        if since:
            # No score filter here: a score that dropped has to remove the indicator again.
            items.append({"key": ["modified"], "values": [since.isoformat()], "operator": "gt",
                          "mode": "or"})  # fmt: skip
        else:
            items.append({"key": ["x_opencti_score"], "values": [str(lowest)], "operator": "gte",
                          "mode": "or"})  # fmt: skip
        cursor, total = None, 0
        while total < self.settings.opencti_max_indicators:
            data = self._graphql(
                INDICATOR_QUERY, {"first": 500, "after": cursor, "filters": _filters(*items)}
            )
            connection = data.get("indicators") or {}
            for edge in connection.get("edges") or []:
                node = edge["node"]
                total += 1
                score = max(0, min(100, int(node.get("x_opencti_score") or 0)))
                for kind, value in values_in_pattern(str(node.get("pattern") or "")):
                    yield IndicatorRecord(
                        type=kind, value=value, source="OpenCTI", external_id=node["id"],
                        score=score,
                        description=str(node.get("description") or node.get("name") or "")[:500],
                        labels=[label["value"] for label in node.get("objectLabel") or []][:20],
                        valid_until=parse_time(node.get("valid_until")),
                        is_deleted=bool(node.get("revoked")) or score < lowest,
                    )  # fmt: skip
            page = connection.get("pageInfo") or {}
            if not page.get("hasNextPage"):
                return
            cursor = page.get("endCursor")


class IndicatorInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    value: str = Field(min_length=3, max_length=2000)
    source: str = Field(default="Local list", min_length=1, max_length=80)
    score: int = Field(default=75, ge=0, le=100)
    description: str = Field(default="", max_length=500)
    valid_until: datetime | None = None

    @field_validator("valid_until", mode="before")
    @classmethod
    def _empty(cls, value: Any) -> Any:
        return value or None


class IndicatorRecord(BaseModel):
    type: IndicatorType
    value: str
    source: str
    score: int
    description: str = ""
    labels: list[str] = []
    external_id: str = ""
    valid_until: datetime | None = None
    is_deleted: bool = False
    updated_at: datetime | None = None


class IndicatorPage(BaseModel):
    indicators: list[IndicatorRecord]
    total: int
    by_source: dict[str, int]


class ImportResult(BaseModel):
    added: int
    rejected: list[str]


_COLUMNS = ["type", "value", "source", "score", "description", "labels", "external_id",
            "valid_until", "is_deleted", "updated_at", "version"]  # fmt: skip


class IntelService:
    def __init__(
        self, db: Database, settings: IntelSettings, providers: list[Any] | None = None
    ) -> None:
        self.db = db
        self.settings = settings
        self.table = f"{db.app}.indicators"
        self.cache = f"{db.app}.intel_lookups"
        self.internal = tuple(
            d.strip().lower().lstrip(".")
            for d in settings.intel_internal_domains.split(",") if d.strip()
        )  # fmt: skip
        if providers is None:
            providers = []
            if settings.opencti_url and settings.opencti_token.get_secret_value():
                providers.append(OpenCTIProvider(settings))
            if settings.virustotal_api_key.get_secret_value():
                providers.append(VirusTotalProvider(settings))
        self.providers: list[Any] = providers
        # Servers that an administrator approved. They are asked only when a person asks.
        self.approved: Callable[[], list[Any]] = list

    # --- lookups ---

    def is_internal(self, kind: IndicatorType, value: str) -> bool:
        """Values that would tell an outside service about the inside of the network."""
        host = urlsplit(value).hostname or "" if kind == "url" else value
        if ip := clean_ip(host):
            address = ipaddress.ip_address(ip)
            return not address.is_global and not is_public(ip)
        if kind == "hash":
            return False
        return "." not in host or any(host == d or host.endswith("." + d) for d in self.internal)

    def lookup(self, value: str, *, refresh: bool = False) -> tuple[list[IntelResult], list[str]]:
        """Answers of every provider, and readable errors of those that failed."""
        known = classify_value(value)
        if known is None:
            raise BadRequestError("Enter an IP address, a domain, a file hash or a URL.")
        kind, canonical = known
        results = self._local(kind, canonical)
        errors: list[str] = []
        internal = self.is_internal(kind, canonical)
        providers = [*self.providers, *self.approved()]
        if internal and providers:
            errors.append("This is an internal value, so it was not sent to outside services.")
        for provider in providers:
            cached = None if refresh else self._cached(provider.name, kind, canonical)
            if cached:
                results.append(cached)
            elif not internal:
                try:
                    result = provider.lookup(kind, canonical)
                    self._remember(result)
                    results.append(result)
                except IntelError as exc:
                    errors.append(str(exc))
        return results, errors

    def _local(self, kind: IndicatorType, value: str) -> list[IntelResult]:
        rows = self.db.query(
            f"SELECT source, score, description, labels, updated_at FROM {self.table} FINAL "
            "WHERE type = {t:String} AND value = {v:String} AND is_deleted = false",
            {"t": kind, "v": value},
            account="rw",
        ).dicts()
        return [
            IntelResult(
                provider="indicators", type=kind, value=value, score=row["score"],
                verdict="malicious" if row["score"] >= 70 else "suspicious",
                summary=f"On the indicator list of {row['source']}. {row['description']}".strip(),
                details={"labels": list(row["labels"]), "source": row["source"]},
                looked_up=row["updated_at"],
            )
            for row in rows
        ]  # fmt: skip

    def _cached(
        self, provider: str, kind: IndicatorType, value: str, hours: int = 0
    ) -> IntelResult | None:
        """The answer from before. With `hours` also one that is older than usual."""
        rows = self.db.query(
            f"SELECT result FROM {self.cache} FINAL WHERE provider = {{p:String}} "
            "AND type = {t:String} AND value = {v:String} "
            "AND looked_up > now() - toIntervalHour({h:UInt32})",
            {"p": provider, "t": kind, "v": value, "h": hours or self.settings.intel_cache_hours},
            account="rw",
        ).rows
        if not rows:
            return None
        result = IntelResult.model_validate_json(rows[0][0])
        result.cached = True
        return result

    def _remember(self, r: IntelResult) -> None:
        self.db.insert(
            self.cache,
            [[r.provider, r.type, r.value, r.verdict, r.score, r.model_dump_json(), r.looked_up,
              time.time_ns()]],
            ["provider", "type", "value", "verdict", "score", "result", "looked_up", "version"],
        )  # fmt: skip

    def for_entities(self, entities: dict[str, list[str]]) -> list[str]:
        """The values of an alert that are worth looking up, the most telling first."""
        found: list[str] = []
        for name in ("threat_indicator", "file_hash", "domain", "dst_ip", "src_ip"):
            for value in entities.get(name, []):
                known = classify_value(value)
                if known and value not in found and not self.is_internal(*known):
                    found.append(value)
        return found[:8]

    # --- the indicator list ---

    def store(self, records: Iterable[IndicatorRecord]) -> int:
        now, version, total = datetime.now(UTC), time.time_ns(), 0
        rows: list[list[Any]] = []

        def flush() -> None:
            if rows:
                self.db.insert(self.table, rows, _COLUMNS)
                rows.clear()

        for r in records:
            total += 1
            rows.append([r.type, r.value, r.source, r.score, r.description, r.labels, r.external_id,
                         r.valid_until, r.is_deleted, now, version + total])  # fmt: skip
            if len(rows) >= 5000:
                flush()
        flush()
        return total

    def page(
        self, *, page: int, page_size: int, search: str = "", source: str = ""
    ) -> IndicatorPage:
        where = ["is_deleted = false"]
        params: dict[str, Any] = {}
        if search:
            where.append("(positionCaseInsensitive(value, {s:String}) > 0 "
                         "OR positionCaseInsensitive(description, {s:String}) > 0)")  # fmt: skip
            params["s"] = search
        if source:
            where.append("source = {src:String}")
            params["src"] = source
        clause = " AND ".join(where)
        rows = self.db.query(
            f"SELECT type, value, source, score, description, labels, external_id, valid_until, "
            f"updated_at FROM {self.table} FINAL WHERE {clause} "
            "ORDER BY updated_at DESC, value LIMIT {limit:UInt32} OFFSET {offset:UInt32}",
            {**params, "limit": page_size, "offset": (page - 1) * page_size},
            account="rw",
        ).dicts()
        total = self.db.query(
            f"SELECT count() FROM {self.table} FINAL WHERE {clause}", params, account="rw"
        ).rows[0][0]
        sources = self.db.query(
            f"SELECT source, count() FROM {self.table} FINAL WHERE is_deleted = false "
            "GROUP BY source",
            account="rw",
        ).rows
        return IndicatorPage(
            indicators=[IndicatorRecord(**r) for r in rows], total=int(total),
            by_source={name: int(count) for name, count in sources},
        )  # fmt: skip

    def add(self, items: list[IndicatorInput]) -> ImportResult:
        records, rejected = [], []
        for item in items:
            known = classify_value(item.value)
            if known is None:
                rejected.append(f"{item.value[:100]}: not an address, domain, hash or URL")
            else:
                records.append(
                    IndicatorRecord(type=known[0], **{**item.model_dump(), "value": known[1]})
                )
        return ImportResult(added=self.store(records), rejected=rejected)

    def import_csv(self, content: bytes, source: str) -> ImportResult:
        """Columns: value, score, description, valid_until. A plain list of values works as well."""
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise BadRequestError("The file must be UTF-8 text.") from exc
        lines = [li for li in text.splitlines() if li.strip() and not li.lstrip().startswith("#")]
        if not lines:
            raise BadRequestError("The file is empty.")
        if "value" not in [c.strip().lower() for c in lines[0].split(",")]:
            lines.insert(0, "value")
        items, rejected = [], []
        for number, row in enumerate(csv.DictReader(io.StringIO("\n".join(lines))), start=2):
            values = {
                (k or "").strip().lower(): (v or "").strip() for k, v in row.items()
                if isinstance(v, str) and v.strip()
            }  # fmt: skip
            allowed = {k: values[k] for k in ("value", "score", "description", "valid_until")
                       if k in values}  # fmt: skip
            try:
                items.append(IndicatorInput(source=source, **allowed))
            except ValidationError as exc:
                rejected.append(f"Line {number}: {exc.errors()[0]['msg']}")
        result = self.add(items)
        return ImportResult(added=result.added, rejected=(rejected + result.rejected)[:100])

    def remove(self, value: str, source: str) -> int:
        known = classify_value(value)
        if known is None:
            raise BadRequestError("This is not a valid indicator.")
        rows = self.db.query(
            f"SELECT type, value, source, score FROM {self.table} FINAL WHERE type = {{t:String}} "
            "AND value = {v:String} AND source = {s:String} AND is_deleted = false",
            {"t": known[0], "v": known[1], "s": source},
            account="rw",
        ).dicts()
        return self.store(IndicatorRecord(**row, is_deleted=True) for row in rows)

    # --- OpenCTI sync ---

    def opencti(self) -> OpenCTIProvider | None:
        return next((p for p in self.providers if isinstance(p, OpenCTIProvider)), None)

    def sync_opencti(self) -> int:
        """Fetch what changed since the last sync. Raises IntelError when OpenCTI fails."""
        provider = self.opencti()
        if provider is None:
            return 0
        last = self.last_sync()
        since = last[0] - timedelta(minutes=10) if last and last[1].get("ok") else None
        started = datetime.now(UTC)
        try:
            count = self.store(provider.indicators(since))
        except (IntelError, AppError) as exc:
            message = str(exc) if isinstance(exc, IntelError) else exc.message
            self._heartbeat(started, {"ok": False, "error": message})
            raise
        self._heartbeat(started, {"ok": True, "indicators": count})
        logger.info("opencti_synced", extra={"indicators": count, "full": since is None})
        return count

    def _heartbeat(self, ts: datetime, stats: dict[str, Any]) -> None:
        self.db.insert(
            f"{self.db.app}.service_heartbeats", [["opencti", "sync", ts, json.dumps(stats)]],
            ["service", "instance", "ts", "stats"],
        )  # fmt: skip

    def last_sync(self) -> tuple[datetime, dict[str, Any]] | None:
        rows = self.db.query(
            f"SELECT ts, stats FROM {self.db.app}.service_heartbeats WHERE service = 'opencti' "
            "ORDER BY ts DESC LIMIT 1",
            account="rw",
        ).rows
        return (rows[0][0], json.loads(rows[0][1])) if rows else None
