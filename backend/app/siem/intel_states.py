"""What is known about one value, with the state of every source.

"Unknown", "no record", "stale", "denied", "quota" and "unavailable" are different answers. None of
them means that a value is harmless.
"""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from app.core.errors import BadRequestError
from app.siem.intel import IntelError, IntelResult, IntelService, classify_value

State = Literal["found", "no_record", "stale", "denied", "quota", "unavailable", "not_sent"]
OLD_HOURS = 24 * 90  # how old an answer may be when its source cannot be reached
_LICENSE = {
    "virustotal": "VirusTotal terms: for your own use, do not pass on",
    "opencti": "Marking of the source in OpenCTI",
}


def _entry(
    title: str,
    state: State,
    note: str = "",
    result: IntelResult | None = None,
    expires: datetime | None = None,
) -> dict[str, Any]:
    details = result.details if result else {}
    markings = details.get("markings") or details.get("marking") or []
    return {
        "source": title, "state": state, "note": note, "verdict": result.verdict if result else None, "confidence": result.score if result else None,
        "summary": result.summary[:500] if result else "", "retrieved_at": result.looked_up if result else None, "from_cache": bool(result and result.cached),
        "expires_at": expires, "markings": markings if isinstance(markings, list) else [str(markings)], "labels": list(details.get("labels", []))[:20],
        "license": _LICENSE.get(result.provider if result else "", str(details.get("license", ""))), "link": result.link if result and result.link.startswith("https://") else "",
    }  # fmt: skip


def describe(intel: IntelService, value: str, *, ask: bool = True) -> dict[str, Any]:
    """Every source with its state. Without `ask`, nothing is sent anywhere."""
    known = classify_value(value)
    if known is None:
        raise BadRequestError("Enter an IP address, a domain, a file hash or a URL.")
    kind, canonical = known
    now, sources = datetime.now(UTC), []
    rows = intel.db.query(
        f"SELECT source, score, description, labels, valid_until, updated_at FROM {intel.table} FINAL WHERE type = {{t:String}} AND value = {{v:String}} AND NOT is_deleted",
        {"t": kind, "v": canonical}, account="rw").dicts()  # fmt: skip
    for row in rows:
        until = row["valid_until"].replace(tzinfo=UTC) if row["valid_until"] else None
        result = IntelResult(provider="indicators", type=kind, value=canonical, verdict="malicious" if row["score"] >= 70 else "suspicious", score=row["score"],
                             summary=row["description"], details={"labels": list(row["labels"])}, looked_up=row["updated_at"])  # fmt: skip
        is_old = until is not None and until < now
        sources.append(
            _entry(
                row["source"],
                "stale" if is_old else "found",
                "The source let this indicator end." if is_old else "",
                result,
                until,
            )
        )
    if not rows:
        sources.append(
            _entry(
                "Indicators in OriSOC",
                "no_record",
                "No list of indicators has it. That does not make it harmless.",
            )
        )
    internal = intel.is_internal(kind, canonical)
    for provider in [*intel.providers, *intel.approved()]:
        cached = intel._cached(provider.name, kind, canonical)
        if cached is None and not internal and ask:
            try:
                cached = provider.lookup(kind, canonical)
                intel._remember(cached)
            except IntelError as exc:
                old = intel._cached(provider.name, kind, canonical, OLD_HOURS)
                state: State = exc.state if exc.state in ("quota", "denied") else "unavailable"  # type: ignore[assignment]
                sources.append(
                    _entry(provider.title, "stale", f"An older answer, because: {exc}", old)
                    if old
                    else _entry(provider.title, state, str(exc))
                )
                continue
        if cached is None:
            sources.append(
                _entry(
                    provider.title,
                    "not_sent",
                    "An internal value is never sent outside."
                    if internal
                    else "Nobody asked this source yet.",
                )
            )
            continue
        expires = cached.looked_up + timedelta(hours=intel.settings.intel_cache_hours)
        sources.append(
            _entry(
                provider.title,
                "no_record" if cached.verdict == "unknown" else "found",
                "",
                cached,
                expires,
            )
        )
    good = [
        s
        for s in sources
        if s["state"] in ("found", "stale") and s["verdict"] not in (None, "unknown")
    ]
    verdicts = {"harmless" if s["verdict"] in ("harmless", "clean") else "bad" for s in good}
    fresh = [s for s in good if s["state"] == "found"]
    state_ = (
        "found"
        if fresh
        else "stale"
        if good
        else "no_record"
        if all(s["state"] in ("no_record", "not_sent") for s in sources)
        else "unknown"
    )
    return {"value": canonical, "type": kind, "state": state_, "is_conflicting": len(verdicts) > 1, "is_internal": internal,
            "highest_confidence": max((s["confidence"] or 0 for s in good), default=None), "sources": sources, "answered_at": now}  # fmt: skip


def sightings(intel: IntelService, value: str, days: int) -> dict[str, Any]:
    """When a value stood in the logs of this tenant. Bounded, and read only."""
    known = classify_value(value)
    if known is None:
        raise BadRequestError("Enter an IP address, a domain, a file hash or a URL.")
    kind, canonical = known
    column = {
        "ip": "(e.src_ip = {v:String} OR e.dst_ip = {v:String})",
        "domain": "lower(e.domain) = {v:String}",
        "hash": "lower(e.file_hash) = {v:String}",
        "url": "e.url = {v:String}",
    }[kind]
    rows = intel.db.query(
        f"SELECT toDate(e.timestamp) AS day, count() AS events, uniqExactIf(e.host, e.host != '') AS hosts, min(e.timestamp) AS first, max(e.timestamp) AS last FROM {intel.db.analytics}.security_events AS e "
        f"WHERE e.timestamp >= {{s:DateTime64(3, 'UTC')}} AND {column} GROUP BY day ORDER BY day", {"v": canonical, "s": datetime.now(UTC) - timedelta(days=days)}).dicts()  # fmt: skip
    return {"value": canonical, "type": kind, "state": "found" if rows else "no_record", "days": rows, "events": sum(r["events"] for r in rows),
            "first": rows[0]["first"] if rows else None, "last": rows[-1]["last"] if rows else None, "searched_days": days,
            "note": "" if rows else f"Not in the logs of the last {days} days. Logs that were never collected are not searched."}  # fmt: skip
