"""Known vulnerabilities from public lists, and which installed versions they may concern.

The records come from files or addresses in the format of the National Vulnerability Database
(JSON, version 2.0), and from the list of vulnerabilities that attackers use. Only public records
are asked for: nothing about the own systems leaves.

A match needs a product and a version. It is an inference, is marked as one, and never replaces
what a scanner has seen. Without a version, or with only a name, nothing is said.
"""

import gzip
import io
import json
import logging
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from itertools import zip_longest
from typing import Any

import httpx
from pydantic import BaseModel

from app.core.config import IntelSettings
from app.core.errors import BadRequestError
from app.core.postgres import Postgres

logger = logging.getLogger("vulnerabilities")

PAGE = 2000
MAX_DAYS = 119  # the database refuses longer periods
MAX_BYTES = 200_000_000
# Endings that Linux distributions add. They often repair a version without changing its number.
_PACKAGE = re.compile(
    r"(?:ubuntu|deb\d|\+deb|\.el\d|\.fc\d|\.amzn|\.suse|-r\d+$|~bpo|\.oe\d)", re.I
)
_NOISE = re.compile(r"\((?:x64|x86|64-bit|32-bit|[a-z]{2}-[A-Z]{2})\)|\bx64\b|\b64-bit\b", re.I)


class Range(BaseModel):
    vendor: str
    product: str
    exact: str = ""
    start: str = ""
    start_excluded: bool = False
    end: str = ""
    end_excluded: bool = False


class Record(BaseModel):
    id: str
    summary: str
    severity: str
    score: float
    status: str  # active or withdrawn
    exploited: bool = False
    published_at: datetime | None = None
    modified_at: datetime | None = None
    affected: list[Range] = []


class Match(BaseModel):
    asset_id: Any
    cve: str
    title: str
    cvss: float
    exploited: bool
    confidence: int
    evidence: str


# --- versions --------------------------------------------------------------------------------


def _parts(version: str) -> list[tuple[int, int, str]]:
    """1.10.2b as things that can be compared. A letter after a number is newer than none, except
    for words such as beta."""
    found: list[tuple[int, int, str]] = []
    for number, word in re.findall(r"(\d+)|([A-Za-z]+)", version):
        if number:
            found.append((2, int(number), ""))
        elif word.lower() in ("alpha", "beta", "rc", "pre", "dev", "preview", "a0", "b0"):
            found.append((0, 0, word.lower()))
        else:
            found.append((1, 0, word.lower()))
    return found


def compare(a: str, b: str) -> int:
    for x, y in zip_longest(_parts(a), _parts(b)):
        if x == y:
            continue
        # 1.2 and 1.2.0 are the same, 1.2 is newer than 1.2-beta, and 1.2a is newer than 1.2
        if x is None or y is None:
            left = x if x is not None else y
            assert left is not None  # noqa: S101
            if left == (2, 0, ""):
                continue
            longer = 1 if left[0] > 0 else -1
            return longer if y is None else -longer
        return 1 if x > y else -1
    return 0


def upstream(version: str) -> tuple[str, bool]:
    """The version of the makers, and whether a distribution packed it."""
    packed = bool(_PACKAGE.search(version))
    plain = re.sub(r"^\d+:", "", version.strip())  # Debian writes an epoch in front
    if packed:
        plain = re.split(r"[-+~]|\.(?=el\d|fc\d|amzn)", plain, maxsplit=1)[0]
    return plain.lstrip("vV"), packed


def is_affected(version: str, r: Range) -> bool:
    if r.exact:
        return compare(version, r.exact) == 0
    if not r.start and not r.end:
        return False  # "all versions" is too vague to say it about a certain one
    if r.start:
        order = compare(version, r.start)
        if order < 0 or (order == 0 and r.start_excluded):
            return False
    if r.end:
        order = compare(version, r.end)
        if order > 0 or (order == 0 and r.end_excluded):
            return False
    return True


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def names(software: str, vendor: str) -> list[str]:
    """How a product may be written in the lists: "Google Chrome 120 (x64)" is chrome."""
    text = _NOISE.sub(" ", software)
    text = re.sub(r"\s+v?\d+(?:\.\d+)*\S*\s*$", "", text.strip())
    full, maker = _plain(text), _plain(vendor)
    found = [full]
    for word in dict.fromkeys((maker, maker.split("_")[0], full.split("_")[0])):
        if word and full.startswith(word + "_"):
            found.append(full.removeprefix(word + "_"))
    found.append(re.sub(r"_(?:server|client|common|core|bin|libs?)$", "", full))
    return [n for n in dict.fromkeys(found) if len(n) > 1]


# --- reading the lists -----------------------------------------------------------------------


def _cpe(criteria: str) -> list[str]:
    return [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", criteria)]


def _ranges(item: dict[str, Any]) -> Iterator[Range]:
    for configuration in item.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch") or []:
                parts = _cpe(str(match.get("criteria", "")))
                if not match.get("vulnerable") or len(parts) < 6 or parts[2] == "h":
                    continue
                exact = parts[5] if parts[5] not in ("*", "-") else ""
                yield Range(
                    vendor=parts[3].lower(), product=parts[4].lower(), exact=exact,
                    start=str(match.get("versionStartIncluding")
                              or match.get("versionStartExcluding") or ""),
                    start_excluded="versionStartExcluding" in match,
                    end=str(match.get("versionEndIncluding")
                            or match.get("versionEndExcluding") or ""),
                    end_excluded="versionEndExcluding" in match,
                )  # fmt: skip


def _score(item: dict[str, Any]) -> tuple[float, str]:
    metrics = item.get("metrics") or {}
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in sorted(metrics.get(name) or [], key=lambda m: m.get("type") != "Primary"):
            data = metric.get("cvssData") or {}
            score = float(data.get("baseScore") or 0)
            word = str(data.get("baseSeverity") or metric.get("baseSeverity") or "").lower()
            return score, word if word in ("low", "medium", "high", "critical") else "medium"
    return 0.0, "informational"


def _time(value: Any) -> datetime | None:
    try:
        found = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return found if found.tzinfo else found.replace(tzinfo=UTC)


def read_cves(content: dict[str, Any]) -> Iterator[Record]:
    if not isinstance(content.get("vulnerabilities"), list):
        raise BadRequestError("This is not a list of CVE records in the NVD format 2.0.")
    for entry in content["vulnerabilities"]:
        item = entry.get("cve") if isinstance(entry, dict) else None
        number = str((item or {}).get("id", ""))
        if not item or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", number):
            continue
        text = next((str(d.get("value")) for d in item.get("descriptions") or []
                     if d.get("lang") == "en"), "")  # fmt: skip
        score, severity = _score(item)
        withdrawn = str(item.get("vulnStatus", "")).lower() == "rejected"
        yield Record(
            id=number, summary=text[:1000], severity=severity, score=score,
            status="withdrawn" if withdrawn else "active",
            exploited=bool(item.get("cisaExploitAdd")), published_at=_time(item.get("published")),
            modified_at=_time(item.get("lastModified")),
            affected=[] if withdrawn else list(_ranges(item))[:2000],
        )  # fmt: skip


class VulnerabilityService:
    def __init__(
        self, pg: Postgres, settings: IntelSettings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.pg, self.settings = pg, settings
        self._transport = transport

    # --- storing -----------------------------------------------------------------------------

    def store(self, records: Iterable[Record], source: str) -> int:
        count = 0
        with self.pg.tx() as c:
            for r in records:
                c.execute(
                    "INSERT INTO cve_records (id, summary, severity, score, status, exploited, "
                    "published_at, modified_at, source, affected) VALUES (%(id)s, %(summary)s, "
                    "%(severity)s, %(score)s, %(status)s, %(exploited)s, %(published_at)s, "
                    "%(modified_at)s, %(source)s, %(ranges)s) ON CONFLICT (id) DO UPDATE SET "
                    "summary = excluded.summary, severity = excluded.severity, "
                    "score = excluded.score, status = excluded.status, "
                    "exploited = cve_records.exploited OR excluded.exploited, "
                    "published_at = excluded.published_at, modified_at = excluded.modified_at, "
                    "source = excluded.source, affected = excluded.affected "
                    # An old file must not take back what a newer one said.
                    "WHERE excluded.modified_at IS NULL OR cve_records.modified_at IS NULL "
                    "OR excluded.modified_at >= cve_records.modified_at",
                    {**r.model_dump(exclude={"affected"}), "source": source,
                     "ranges": json.dumps([a.model_dump(exclude_defaults=True)
                                           for a in r.affected])},
                )  # fmt: skip
                c.execute("DELETE FROM cve_products WHERE cve_id = %s", [r.id])
                for product in {a.product for a in r.affected}:
                    c.execute("INSERT INTO cve_products (product, cve_id) VALUES (%s, %s)",
                              [_plain(product), r.id])  # fmt: skip
                count += 1
        return count

    def mark_exploited(self, content: dict[str, Any]) -> int:
        """The list of vulnerabilities that attackers are known to use."""
        numbers = [str(v.get("cveID")) for v in content.get("vulnerabilities") or []]
        if not any(n.startswith("CVE-") for n in numbers):
            raise BadRequestError("This is not a list of exploited vulnerabilities.")
        return self.pg.run(
            "UPDATE cve_records SET exploited = true WHERE id = ANY(%s) AND NOT exploited",
            [numbers],
        )

    def import_file(self, data: bytes, name: str) -> int:
        """Without a connection to the internet: the same content from a file."""
        if data[:2] == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as file:
                data = file.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise BadRequestError("The file is larger than 200 MB. Split it.")
        try:
            content = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            raise BadRequestError("The file is not JSON.") from exc
        if not isinstance(content, dict):
            raise BadRequestError("The file has another form.")
        items = content.get("vulnerabilities")
        first = items[0] if isinstance(items, list) and items else {}
        if isinstance(first, dict) and "cveID" in first:
            count = self.mark_exploited(content)
            self._note("exploited", count)
        else:
            count = self.store(read_cves(content), name[:200])
            self._note("cve", count)
        return count

    def _note(self, name: str, count: int, position: str = "", problem: str = "") -> None:
        self.pg.run(
            "INSERT INTO cve_feeds (name, refreshed_at, position, records, problem) VALUES "
            "(%(n)s, CASE WHEN %(e)s = '' THEN now() END, %(p)s, %(c)s, %(e)s) "
            "ON CONFLICT (name) DO UPDATE SET problem = excluded.problem, "
            "refreshed_at = coalesce(excluded.refreshed_at, cve_feeds.refreshed_at), "
            "records = cve_feeds.records + excluded.records, "
            "position = CASE WHEN excluded.position = '' THEN cve_feeds.position "
            "ELSE excluded.position END",
            {"n": name, "p": position, "c": count, "e": problem[:300]},
        )

    # --- fetching ----------------------------------------------------------------------------

    def refresh(self, now: datetime | None = None) -> int:
        """What changed since the last time. Each page is stored before the next is asked for."""
        now, count = now or datetime.now(UTC), 0
        s = self.settings
        if s.cve_feed_url:
            count += self._try("cve", lambda: self._fetch_changes(now))
        if s.exploited_feed_url:
            count += self._try("exploited", self._fetch_exploited)
        return count

    def _try(self, name: str, work: Any) -> int:
        try:
            return int(work())
        except (httpx.HTTPError, BadRequestError, ValueError) as exc:
            problem = str(exc) if isinstance(exc, BadRequestError) else type(exc).__name__
            self._note(name, 0, problem=problem)
            logger.error("feed_failed", extra={"feed": name, "problem": problem})
            return 0

    def _get(self, url: str, **params: Any) -> dict[str, Any]:
        key = self.settings.cve_api_key.get_secret_value()
        with httpx.Client(timeout=60, transport=self._transport) as client:
            answer = client.get(url, params=params or None, headers={"apiKey": key} if key else {})
        if answer.status_code != 200:
            raise BadRequestError(f"The server answered with HTTP {answer.status_code}.")
        content = answer.json()
        if not isinstance(content, dict):
            raise BadRequestError("The answer has another form.")
        return content

    def _fetch_changes(self, now: datetime) -> int:
        row = self.pg.one("SELECT position FROM cve_feeds WHERE name = 'cve'")
        since = _time(row["position"]) if row and row["position"] else None
        since = since or now - timedelta(days=MAX_DAYS)
        total = 0
        for _ in range(40):  # about a dozen years of changes in periods of 119 days
            until, start = min(now, since + timedelta(days=MAX_DAYS)), 0
            while True:
                content = self._get(
                    self.settings.cve_feed_url, startIndex=start, resultsPerPage=PAGE,
                    lastModStartDate=since.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    lastModEndDate=until.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                )  # fmt: skip
                found = self.store(read_cves(content), "nvd")
                total += found
                start += PAGE
                if start >= int(content.get("totalResults") or 0):
                    break
            self._note("cve", total, until.isoformat())
            since = until
            if until >= now:
                break
        return total

    def _fetch_exploited(self) -> int:
        count = self.mark_exploited(self._get(self.settings.exploited_feed_url))
        self._note("exploited", count)
        return count

    # --- matching ----------------------------------------------------------------------------

    def match(self) -> dict[str, int]:
        """Compares the installed software of this tenant with the lists. A scanner's finding
        always stays as it is, and what no longer matches is closed."""
        software = self.pg.all(
            "SELECT asset_id, name, version, vendor FROM asset_software ORDER BY asset_id"
        )
        by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
        unknown = 0
        for item in software:
            if not re.search(r"\d", item["version"]):
                unknown += 1  # nothing is said about it, neither good nor bad
                continue
            for name in names(item["name"], item["vendor"]):
                by_name[name].append(item)
        found: dict[tuple[Any, str], Match] = {}
        rows = self.pg.all(
            "SELECT r.id, r.summary, r.score, r.exploited, r.affected, p.product "
            "FROM cve_products p JOIN cve_records r ON r.id = p.cve_id "
            "WHERE p.product = ANY(%s) AND r.status = 'active'", [list(by_name)],
        )  # fmt: skip
        for row in rows:
            for item in by_name[row["product"]]:
                if (match := _judge(row, item)) is None:
                    continue
                key = (item["asset_id"], row["id"])
                if key not in found or found[key].confidence < match.confidence:
                    found[key] = match
        with self.pg.tx() as c:
            new = 0
            for m in found.values():
                done = c.execute(
                    "INSERT INTO asset_vulnerabilities (asset_id, cve, title, cvss, exploited, "
                    "status, source, origin, confidence, evidence) VALUES (%s, %s, %s, %s, %s, "
                    "'open', 'version list', 'inferred', %s, %s) ON CONFLICT (asset_id, cve) DO "
                    "UPDATE SET cvss = excluded.cvss, exploited = excluded.exploited, "
                    "confidence = excluded.confidence, evidence = excluded.evidence, "
                    "title = excluded.title, status = CASE WHEN asset_vulnerabilities.status = "
                    "'accepted' THEN 'accepted' ELSE 'open' END, fixed_at = NULL "
                    "WHERE asset_vulnerabilities.origin = 'inferred' RETURNING xmax = 0 AS is_new",
                    [m.asset_id, m.cve, m.title, m.cvss, m.exploited, m.confidence, m.evidence],
                ).fetchone()
                new += bool(done and done["is_new"])
            open_now = [f"{m.asset_id} {m.cve}" for m in found.values()]
            closed = c.execute(
                "UPDATE asset_vulnerabilities SET status = 'fixed', fixed_at = now(), "
                "evidence = 'The installed version is not affected any more, or the record was "
                "withdrawn.' WHERE origin = 'inferred' AND status = 'open' "
                "AND NOT (asset_id::text || ' ' || cve) = ANY(%s)", [open_now],
            ).rowcount  # fmt: skip
        return {"open": len(found), "new": new, "closed": closed, "without_version": unknown}

    def state(self) -> dict[str, Any]:
        """For the page of the assets: how fresh the lists are."""
        feeds = self.pg.all("SELECT name, refreshed_at, records, problem FROM cve_feeds")
        row = self.pg.one(
            "SELECT count(*) AS records, max(modified_at) AS newest, "
            "count(*) FILTER (WHERE status = 'withdrawn') AS withdrawn, "
            "count(*) FILTER (WHERE exploited) AS exploited FROM cve_records"
        )
        inferred = self.pg.one(
            "SELECT count(*) AS n FROM asset_vulnerabilities "
            "WHERE origin = 'inferred' AND status = 'open'"
        )
        return {
            **(row or {}),
            "feeds": feeds,
            "inferred_open": inferred["n"] if inferred else 0,
            "is_on": bool(self.settings.cve_feed_url or self.settings.exploited_feed_url),
        }


def _judge(row: dict[str, Any], item: dict[str, Any]) -> Match | None:
    version, packed = upstream(item["version"])
    maker, full = _plain(item["vendor"]), _plain(item["name"])
    for raw in row["affected"]:
        r = Range(**raw)
        if _plain(r.product) != row["product"] or not is_affected(version, r):
            continue
        vendor = _plain(r.vendor)
        known = (bool(maker) and (vendor in maker or maker in vendor)) or full.startswith(
            f"{vendor}_"
        )
        if maker and not known:
            continue  # the same name from somebody else
        confidence = (80 if known else 50) - (40 if packed else 0)
        limit = (f"exactly {r.exact}" if r.exact else " ".join(filter(None, (
            f"{'after' if r.start_excluded else 'from'} {r.start}" if r.start else "",
            f"{'before' if r.end_excluded else 'up to'} {r.end}" if r.end else ""))))  # fmt: skip
        evidence = f"{item['name']} {item['version']} is installed. Affected: {r.product} {limit}."
        if packed:
            evidence += " The distribution may have repaired it without a new number."
        if not known:
            evidence += " The maker is not known, so it may be another product."
        return Match(asset_id=item["asset_id"], cve=row["id"], title=row["summary"][:300],
                     cvss=min(10, round(row["score"], 1)), exploited=row["exploited"],
                     confidence=confidence, evidence=evidence)  # fmt: skip
    return None
