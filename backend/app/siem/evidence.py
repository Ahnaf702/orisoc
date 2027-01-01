"""Everything about a case in one file that somebody else can check.

The package holds the case, its alerts with the rule as it was, the searches, the events, who did
what, and what may be missing. SHA256SUMS names every file, so `sha256sum -c SHA256SUMS` shows
whether one was changed. The sum of that list is also in the audit log of OriSOC.
"""

import csv
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app import __version__
from app.ai.privacy import Outbound, OutboundFilter
from app.core.clickhouse import Database
from app.core.errors import AppError
from app.core.postgres import Postgres
from app.services.semantic import TimeRange
from app.services.signing import SigningService
from app.siem.alerts import Alert
from app.siem.cases import CaseService
from app.siem.detections import RuleService
from app.siem.logs import LogSearchService
from app.siem.query import QueryError

MAX_EVENTS = 5000

README = """Evidence package of case #{number}
{title}

Made {made} UTC by {actor} with OriSOC {version}, tenant {tenant}. All times are UTC.
{redaction}
case.json        the case, its times and its service levels
timeline.csv     what happened, in order
alerts.json      the alerts, each with the rule and the revision that raised it
searches.json    the searches that find the events again, with their periods
events.jsonl     the events ({events}{cut}), as they were stored, with their ids
evidence.json    what people kept, with the SHA-256 of each piece from when it was added
custody.json     who did what to the case, in order
actions.json     response actions, who asked, who approved, and what became of them
gaps.json        log sources that were silent or incomplete in this period
SHA256SUMS       the check sums. Run: sha256sum -c SHA256SUMS

The sum of SHA256SUMS is in the audit log of OriSOC, under case.package. When there is a
MANIFEST.sig, scripts/verify_evidence.py of OriSOC checks the signature without OriSOC.
{notes}"""


class EvidencePackages:
    def __init__(
        self, pg: Postgres, db: Database, cases: CaseService, logs: LogSearchService,
        names: OutboundFilter, signing: SigningService | None = None,
    ) -> None:  # fmt: skip
        self.signing = signing
        self.pg, self.db, self.cases, self.logs, self.names = pg, db, cases, logs, names
        self.rules = RuleService(db)

    def build(
        self, case_id: UUID, actor: str, *, redact: bool = False, levels: Any = None
    ) -> tuple[bytes, dict[str, Any]]:
        detail = self.cases.detail(case_id)
        case, alerts = detail["case"], detail["alerts"]
        now = datetime.now(UTC)
        notes: list[str] = []
        searches = [
            {"alert_id": str(a.id), "label": e.label, "query": e.query, "from": e.start,
             "to": e.end, "events": e.count}
            for a in alerts for e in a.evidence
        ]  # fmt: skip
        events, is_cut = self._events(searches, notes)
        start = min((a.first_seen for a in alerts), default=case.created_at) - timedelta(hours=1)
        end = max((a.last_seen for a in alerts), default=case.created_at) + timedelta(hours=1)
        files: dict[str, str] = {
            "case.json": _json({"case": case.model_dump(), "service_levels": levels}),
            "timeline.csv": _timeline(detail["timeline"]),
            "alerts.json": _json([self._alert(a) for a in alerts]),
            "searches.json": _json(searches),
            "events.jsonl": "".join(json.dumps(e, default=str, ensure_ascii=False) + "\n"
                                    for e in events),
            "evidence.json": _json(detail["evidence"]),
            "custody.json": _json(detail["activity"]),
            "actions.json": _json(self._actions(case_id)),
            "gaps.json": _json(self._gaps(start, end, events)),
        }  # fmt: skip
        redaction = ""
        if redact:
            used = Outbound()
            files = {n: self.names.hide(t, used, free_text=True) for n, t in files.items()}
            redaction = (
                f"\nREDACTED: {len(used.originals)} names, accounts, computers and "
                "internal addresses were replaced. The same\nstand-in always means the "
                "same name. Sums of evidence.json belong to the original content.\n"
            )
        title = f"Case {case.number}" if redact else case.title
        files["README.txt"] = README.format(
            number=case.number, title=title, made=f"{now:%Y-%m-%d %H:%M:%S}", actor=actor,
            version=__version__, tenant=self.pg.tenant, redaction=redaction, events=len(events),
            cut=f", only the first {MAX_EVENTS}" if is_cut else "",
            notes="".join(f"\nNOTE: {n}" for n in dict.fromkeys(notes)),
        )  # fmt: skip
        sums = "".join(f"{hashlib.sha256(t.encode()).hexdigest()}  {n}\n"
                       for n, t in sorted(files.items()))  # fmt: skip
        about = {"kind": "case", "case": case.number, "made_by": actor, "redacted": redact}
        package = pack({n: t.encode() for n, t in {**files, "SHA256SUMS": sums}.items()}, now,
                       self.signing, about)  # fmt: skip
        summary = {"number": case.number, "sums_sha256": hashlib.sha256(sums.encode()).hexdigest(),
                   "events": len(events), "alerts": len(alerts), "redacted": redact,
                   "notes": notes}  # fmt: skip
        summary["signed"] = bool(self.signing and self.signing.is_ready)
        return package, summary

    def _alert(self, alert: Alert) -> dict[str, Any]:
        """The rule that was in force when the alert was raised, not the one of today."""
        versions = [v for v in self.rules.history(alert.rule_id) if v.ts <= alert.created_at]
        rule = (
            {"revision": versions[0].version, "changed_at": versions[0].ts,
             "changed_by": versions[0].actor, "rule": versions[0].rule.model_dump(mode="json")}
            if versions else None
        )  # fmt: skip
        return {**alert.model_dump(mode="json"), "rule_at_that_time": rule}

    def _events(
        self, searches: list[dict[str, Any]], notes: list[str]
    ) -> tuple[list[dict[str, Any]], bool]:
        found: dict[str, dict[str, Any]] = {}
        for search in searches:
            left = MAX_EVENTS - len(found)
            if left <= 0:
                return list(found.values()), True
            try:
                where, params = self.logs.where(
                    search["query"],
                    TimeRange(start=search["from"], end=search["to"] + timedelta(milliseconds=1)),
                )
                rows = self.db.query(
                    f"SELECT * FROM {self.logs.table} WHERE {where} "
                    f"ORDER BY e.timestamp, e.event_id LIMIT {left + 1}", params,
                ).dicts()  # fmt: skip
            except (AppError, QueryError, ValueError) as exc:
                notes.append(f"A search could not be repeated ({type(exc).__name__}).")
                continue
            if len(rows) < min(search["events"], left):
                notes.append(
                    f"The alert counted {search['events']} events, and {len(rows)} are still "
                    "stored. The retention period may have passed for the others."
                )
            for row in rows[:left]:
                found[str(row["event_id"])] = {k: v for k, v in row.items()
                                               if v not in ("", 0, None, {})}  # fmt: skip
            if len(rows) > left:
                return list(found.values()), True
        return list(found.values()), False

    def _actions(self, case_id: UUID) -> list[dict[str, Any]]:
        rows = self.pg.all(
            "SELECT * FROM response_actions WHERE case_id = %s ORDER BY requested_at", [case_id]
        )
        steps = self.pg.all(
            "SELECT action_id, ts, step, actor, details, previous, hash FROM response_audit "
            "WHERE action_id = ANY(%s) ORDER BY id", [[r["id"] for r in rows]],
        )  # fmt: skip
        return [
            {**{k: v for k, v in r.items() if k != "tenant"},
             "steps": [s for s in steps if s["action_id"] == r["id"]]} for r in rows
        ]  # fmt: skip

    def _gaps(self, start: datetime, end: datetime, events: list[dict[str, Any]]) -> dict[str, Any]:
        rows = self.pg.all(
            "SELECT source_name, source_type, kind, subject, since, resolved_at "
            "FROM source_problems WHERE since < %s AND (resolved_at IS NULL OR resolved_at > %s) "
            "ORDER BY since", [end, start],
        )  # fmt: skip
        return {
            "from": start, "to": end, "problems": rows,
            "sources_of_the_events": sorted({str(e.get("source_name", "")) for e in events}),
            "meaning": "An empty list means that OriSOC noticed nothing. It is no proof that "
                       "every event arrived.",
        }  # fmt: skip


def pack(
    files: dict[str, bytes], now: datetime, signing: SigningService | None, about: dict[str, Any]
) -> bytes:
    """A ZIP file, with a signed list of its files when this server can sign."""
    if signing and signing.is_ready:
        files = {**files, **signing.manifest(files, about)}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as package:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, now.timetuple()[:6])
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            package.writestr(info, data)
    return out.getvalue()


def _json(value: Any) -> str:
    return json.dumps(value, default=_plain, ensure_ascii=False, indent=1) + "\n"


def _plain(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _timeline(entries: list[dict[str, Any]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["from_utc", "to_utc", "kind", "title", "severity", "techniques", "id",
                     "events"])  # fmt: skip
    for e in entries:
        cells = [
            f"{e['at']:%Y-%m-%d %H:%M:%S.%f}"[:-3],
            f"{e['until']:%Y-%m-%d %H:%M:%S.%f}"[:-3],
            e["kind"],
            e["title"],
            e["severity"],
            " ".join(e["mitre"]),
            e["ref"],
            e["count"],
        ]
        # A cell that starts like this is a formula for a spreadsheet.
        writer.writerow([f"'{c}" if str(c)[:1] in ("=", "+", "-", "@") else c for c in cells])
    return out.getvalue()
