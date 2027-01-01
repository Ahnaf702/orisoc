#!/usr/bin/env python3
"""Checks the audit log of OriSOC on another computer, without OriSOC.

    python3 verify_audit_log.py EXPORT.zip --key PUBLIC_KEY [--against COPY.ndjson]

EXPORT.zip comes from GET /api/v1/audit-log/export. PUBLIC_KEY is the key in base64, or a file that holds
it. Get it from somebody you trust and not from the export. COPY.ndjson is what scripts/audit_receiver.py
wrote at the independent receiver: with it a history that was written again as a whole shows too.

Ends with 0 when everything fits, with 1 when something differs, and with 2 when a file cannot be read.
It needs verify_evidence.py in the same folder, and nothing but the standard library.
"""

import argparse
import base64
import bisect
import hashlib
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_evidence import is_signed, read_key

FIELDS = ["event_id", "ts", "happened_at", "actor_id", "actor_email", "actor_role", "action", "resource", "outcome", "ip",
          "request_id", "details", "writer", "number", "session", "reason", "policy"]  # fmt: skip
SIGNED = (
    "tenant",
    "number",
    "from_ts",
    "to_ts",
    "records",
    "root",
    "writers",
    "gaps",
    "previous",
    "key_id",
)


def record_hash(row: dict) -> str:
    text = json.dumps(
        {k: row[k] for k in FIELDS}, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(text.encode()).hexdigest()


def _signed(point: dict, text: bytes, keys: list[bytes]) -> bool:
    fits = [k for k in keys if hashlib.sha256(k).hexdigest()[:16] == point["key_id"]]
    return any(is_signed(k, text, base64.b64decode(point["signature"])) for k in fits)


def problems(
    points: list[dict], records: list[dict], keys: list[bytes], copies: dict[int, str]
) -> list[str]:
    found, previous = [], None
    points = sorted(points, key=lambda p: p["number"])
    sums: dict[int, list[str]] = {p["number"]: [] for p in points}
    # The same form for all times, so that text compares like time.
    begins = [p["from_ts"][:19] + ".000Z" for p in points]
    for row in records:
        place = bisect.bisect_right(begins, row["ts"]) - 1
        home = (
            points[place]
            if place >= 0 and row["ts"] < points[place]["to_ts"][:19] + ".000Z"
            else None
        )
        if home is None:
            found.append(f"Record {row['event_id']} belongs to no checkpoint.")
        else:
            sums[home["number"]].append(record_hash(row))
    for p in points:
        name = f"Checkpoint {p['number']}"
        text = json.dumps({k: p[k] for k in SIGNED}, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(text).hexdigest() != p["hash"]:
            found.append(f"{name}: its content does not fit its hash.")
        if not _signed(p, text, keys):
            found.append(f"{name}: the signature is wrong, or its key {p['key_id']} was not given.")
        if previous and (
            p["number"] != previous["number"] + 1 or p["previous"] != previous["hash"]
        ):
            found.append(f"{name}: the one before it is missing or was replaced.")
        if len(sums[p["number"]]) != p["records"]:
            found.append(
                f"{name}: {p['records']} records were signed, and {len(sums[p['number']])} are here."
            )
        elif hashlib.sha256("\n".join(sorted(sums[p["number"]])).encode()).hexdigest() != p["root"]:
            found.append(f"{name}: a record was changed.")
        found += [
            f"{name}: {g['missing']} records of {g['writer']} never arrived." for g in p["gaps"]
        ]
        if copies and copies.get(p["number"]) != p["hash"]:
            word = "has another hash" if p["number"] in copies else "is not there"
            found.append(f"{name}: at the independent receiver it {word}.")
        previous = p
    if copies and points:
        lost = [
            n for n in copies if points[0]["number"] <= n <= points[-1]["number"] and n not in sums
        ]
        found += [
            f"Checkpoint {n} is at the independent receiver, and is missing here." for n in lost
        ]
    return found


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("export", type=Path)
    parser.add_argument(
        "--key", required=True, action="append", help="again for each key, after a change of keys"
    )
    parser.add_argument("--against", type=Path)
    args = parser.parse_args()
    try:
        keys = [read_key(k) for k in args.key]
        with zipfile.ZipFile(args.export) as archive:
            points = json.loads(archive.read("checkpoints.json"))
            records = [
                json.loads(line) for line in archive.read("records.ndjson").decode().splitlines()
            ]
        copies = {}
        if args.against:
            for line in args.against.read_text("utf-8").splitlines():
                point = json.loads(line)["checkpoint"]
                copies[point["number"]] = point["hash"]
        found = problems(points, records, keys, copies)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"Cannot be read: {exc}", file=sys.stderr)
        return 2
    for text in found:
        print(f"PROBLEM  {text}")
    first, last = (points[0]["from_ts"], points[-1]["to_ts"]) if points else ("nothing", "nothing")
    print(f"{len(points)} checkpoints and {len(records)} records from {first} to {last}: "
          + (f"{len(found)} problems." if found else "everything fits."))  # fmt: skip
    if not args.against:
        print(
            "Without --against, a history that was written again as a whole, with the key, would not show."
        )
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
