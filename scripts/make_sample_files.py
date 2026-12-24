"""Regenerate sample_data/ with current timestamps.

Usage (from the repository root): python scripts/make_sample_files.py
Only the standard library is needed.
"""

import csv
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "sample_data"
NOW = datetime.now(UTC).replace(second=0, microsecond=0)


def at(minutes: int) -> str:
    return (NOW - timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def order(i: int, product: str, revenue: str, country: str, plan: str) -> dict[str, object]:
    return {
        "event_name": "order_completed",
        "timestamp": at(600 - i * 7),
        "source": "checkout",
        "user_id": f"user_sample_{i:02d}",
        "account_id": f"acct_sample_{i % 5}",
        "country": country,
        "platform": ["web", "ios", "android"][i % 3],
        "plan": plan,
        "product": product,
        "revenue": revenue,
        "properties": {"quantity": 1},
    }


def request(i: int, endpoint: str, code: int, duration: float) -> dict[str, object]:
    return {
        "event_name": "api_request",
        "timestamp": at(500 - i * 5),
        "source": "api-gateway",
        "endpoint": endpoint,
        "status": "error" if code >= 500 else "ok",
        "status_code": code,
        "duration_ms": duration,
        "properties": {"method": "GET"},
    }


VALID = [
    *(order(i, p, r, c, plan) for i, (p, r, c, plan) in enumerate([
        ("Insights", "49.00", "US", "starter"), ("Automation", "99.00", "GB", "pro"),
        ("Storage", "19.00", "DE", "free"), ("Support", "199.00", "US", "enterprise"),
        ("Insights", "98.00", "BD", "pro"), ("Storage", "38.00", "IN", "starter"),
    ])),
    *(request(i, e, c, d) for i, (e, c, d) in enumerate([
        ("/v1/reports", 200, 131.5), ("/v1/search", 200, 72.0), ("/v1/reports", 502, 903.2),
        ("/v1/search", 200, 88.4),
    ])),
]  # fmt: skip

BAD = [
    VALID[0],
    {**VALID[1], "country": "usa"},
    {**VALID[2], "revenue": "-19.00"},
    {**VALID[3], "timestamp": "last Tuesday"},
    {"event_name": "unknown_event", "timestamp": at(30)},
    {k: v for k, v in VALID[4].items() if k != "account_id"},
    {**VALID[6], "properties": {"method": "TELEPORT"}},
    VALID[7],
]

COLUMNS = ["event_name", "timestamp", "source", "user_id", "account_id", "country", "platform",
           "plan", "product", "revenue", "endpoint", "status", "status_code", "duration_ms",
           "properties.quantity", "properties.method"]  # fmt: skip


def write_csv(path: Path, events: list[dict[str, object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, COLUMNS, lineterminator="\n")
        writer.writeheader()
        for event in events:
            flat = {k: v for k, v in event.items() if k != "properties"}
            for key, value in dict(event.get("properties") or {}).items():  # type: ignore[call-overload]
                flat[f"properties.{key}"] = value
            writer.writerow(flat)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "events.json").write_text(json.dumps({"events": VALID}, indent=2) + "\n", "utf-8")
    (OUT / "events.ndjson").write_text("".join(json.dumps(e) + "\n" for e in VALID), "utf-8")
    write_csv(OUT / "events.csv", VALID)
    write_csv(OUT / "events_with_errors.csv", BAD)
    print(f"Wrote 4 files to {OUT}")


if __name__ == "__main__":
    main()
