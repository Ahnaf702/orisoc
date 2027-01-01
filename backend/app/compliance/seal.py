"""Makes a change of the audit log visible.

Every process numbers its records. Every few minutes a checkpoint counts a sum over all records of the
time since the last one, holds the hash of the checkpoint before it, and is signed. A copy goes to a
receiver that somebody else runs. So a record that was changed, removed or never arrived shows.

What this does not prove: whoever controls the server of OriSOC, its databases and CREDENTIALS_KEY can
write a false history from that moment on. Only the copies at the independent receiver tell what was
there before, so the receiver must belong to somebody else. And OriSOC can record only what it is asked
to do: a person with root rights works around it.
"""

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from app.core.clickhouse import Database
from app.core.errors import AppError, BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.services.credentials import CredentialService
from app.services.signing import SigningService
from app.services.store import Store

EVERY = timedelta(minutes=5)
SETTLE = timedelta(seconds=90)  # records that are still on their way to the database
FIELDS = ["event_id", "ts", "happened_at", "actor_id", "actor_email", "actor_role", "action", "resource", "outcome", "ip",
          "request_id", "details", "writer", "number", "session", "reason", "policy"]  # fmt: skip
NOTHING = "0" * 64


class Receiver(BaseModel):
    """A program that somebody else runs, such as scripts/audit_receiver.py."""

    model_config = ConfigDict(extra="forbid")
    url: str = Field(pattern=r"^https?://[^\s/]+", max_length=500)
    credential: str = Field(max_length=120)
    with_records: bool = True  # the records themselves too, so that a removed one can be read there
    is_enabled: bool = True


def record_hash(row: dict[str, Any]) -> str:
    """The same bytes here and in scripts/verify_audit_log.py."""

    def plain(value: Any) -> Any:
        if isinstance(value, datetime):
            return (
                value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.")
                + f"{value.microsecond // 1000:03}Z"
            )
        return value if isinstance(value, int | str) else str(value)

    text = json.dumps(
        {k: plain(row[k]) for k in FIELDS},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(text.encode()).hexdigest()


def root_of(hashes: list[str]) -> str:
    return hashlib.sha256("\n".join(sorted(hashes)).encode()).hexdigest()


def checkpoint_text(point: dict[str, Any]) -> bytes:
    """What the hash and the signature are about."""

    def plain(value: Any) -> Any:
        return (
            value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if isinstance(value, datetime)
            else value
        )

    keys = (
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
    return json.dumps(
        {k: plain(point[k]) for k in keys}, sort_keys=True, separators=(",", ":")
    ).encode()


class SealService:
    def __init__(
        self, pg: Postgres, db: Database, signing: SigningService, credentials: CredentialService
    ) -> None:
        self.pg, self.db, self.signing, self.credentials = pg, db, signing, credentials
        self.receivers = Store(pg, "audit_receiver", Receiver, "receiver")
        self.table = f"{db.app}.audit_log"

    def records(
        self, start: datetime, end: datetime, limit: int = 2_000_000
    ) -> list[dict[str, Any]]:
        rows = self.db.query(
            f"SELECT {', '.join(FIELDS)} FROM {self.table} WHERE ts >= {{a:DateTime64(3, 'UTC')}} AND "
            f"ts < {{b:DateTime64(3, 'UTC')}} ORDER BY ts, event_id LIMIT {limit}", {"a": start, "b": end}, account="rw").dicts()  # fmt: skip
        return [{**r, "event_id": str(r["event_id"]), "number": int(r["number"])} for r in rows]

    def _last(self) -> dict[str, Any] | None:
        row = self.pg.one("SELECT * FROM audit_checkpoints ORDER BY number DESC LIMIT 1")
        return dict(row) if row else None

    def _numbers(self, start: datetime, end: datetime) -> dict[str, tuple[int, int, int]]:
        """For each process its first and last number and how many of them are here."""
        rows = self.db.query(
            f"SELECT writer, min(number), max(number), uniqExact(number) FROM {self.table} WHERE writer != '' AND "
            "ts >= {a:DateTime64(3, 'UTC')} AND ts < {b:DateTime64(3, 'UTC')} GROUP BY writer",
            {"a": start, "b": end}, account="rw").rows  # fmt: skip
        return {r[0]: (int(r[1]), int(r[2]), int(r[3])) for r in rows}

    def _known(self, names: list[str], before: datetime) -> dict[str, int]:
        """The last number of each process until then."""
        rows = self.db.query(f"SELECT writer, max(number) FROM {self.table} WHERE writer IN {{n:Array(String)}} AND "
                             "ts < {b:DateTime64(3, 'UTC')} GROUP BY writer", {"n": names, "b": before}, account="rw").rows  # fmt: skip
        return {r[0]: int(r[1]) for r in rows}

    def make(self, now: datetime | None = None, *, force: bool = False) -> dict[str, Any] | None:
        """The next checkpoint, when its time has come."""
        if not self.signing.is_ready:
            return None
        now = now or datetime.now(UTC)
        end = (now - (timedelta(0) if force else SETTLE)).replace(microsecond=0)
        last = self._last()
        start = last["to_ts"] if last else self._first(end)
        if end <= start or (not force and last and end - start < EVERY):
            return None
        rows = self.records(start, end)
        writers, gaps = {}, []
        numbers = self._numbers(start, end)
        known = self._known(list(numbers), start)
        for name, (low, high, count) in numbers.items():
            # What was before the first checkpoint is not known, so nothing is said about it.
            before = known.get(name, 0) if last else low - 1
            if (missing := high - before - count) > 0:
                gaps.append({"writer": name, "from": before + 1, "to": high, "missing": missing})
            writers[name] = high
        key_id, key = self.signing._current()
        point = {
            "tenant": self.pg.tenant, "number": last["number"] + 1 if last else 1, "from_ts": start, "to_ts": end,
            "records": len(rows), "root": root_of([record_hash(r) for r in rows]), "writers": writers, "gaps": gaps,
            "previous": last["hash"] if last else NOTHING, "key_id": key_id,
        }  # fmt: skip
        text = checkpoint_text(point)
        point["hash"] = hashlib.sha256(text).hexdigest()
        point["signature"] = base64.b64encode(key.sign(text)).decode()
        try:
            self.pg.run(
                "INSERT INTO audit_checkpoints (number, from_ts, to_ts, records, root, writers, gaps, previous, hash, key_id, "
                "signature) VALUES (%(number)s, %(from_ts)s, %(to_ts)s, %(records)s, %(root)s, %(writers)s, %(gaps)s, "
                "%(previous)s, %(hash)s, %(key_id)s, %(signature)s)",
                {**point, "writers": Jsonb(writers), "gaps": Jsonb(gaps)})  # fmt: skip
        except ConflictError:
            return None  # another process made it
        return point

    def _first(self, end: datetime) -> datetime:
        row = self.db.query(f"SELECT min(ts) FROM {self.table}", account="rw").rows[0]
        first = row[0].replace(tzinfo=UTC) if row[0] and row[0].year > 1971 else end - EVERY
        return max(first, end - timedelta(days=30)).replace(microsecond=0)

    # --- checking -----------------------------------------------------------------------------------

    def points(
        self, since: datetime | None = None, until: datetime | None = None, limit: int = 20_000
    ) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT * FROM audit_checkpoints WHERE to_ts > %s AND from_ts < %s ORDER BY number LIMIT %s",
            [since or datetime(2000, 1, 1, tzinfo=UTC), until or datetime(2200, 1, 1, tzinfo=UTC), limit])]  # fmt: skip

    def verify(self, since: datetime | None = None) -> dict[str, Any]:
        """Counts every sum again and names what does not fit."""
        points = self.points(since)
        receiver = self.receiver()
        found: dict[str, Any] = {
            "checkpoints": len(points), "problems": [], "missing": 0, "records": 0, "last": points[-1]["to_ts"] if points else None,
            "has_receiver": receiver is not None, "not_copied": sum(1 for p in points if p["copied_at"] is None),
        }  # fmt: skip
        if not points:
            return found
        keys = {k["id"]: k["public_key"] for k in self.signing.keys()}  # noqa: SIM118
        sums: dict[int, list[str]] = {p["number"]: [] for p in points}
        rows, index = self.records(points[0]["from_ts"], points[-1]["to_ts"]), 0
        for row in rows:
            while index < len(points) and row["ts"] >= points[index]["to_ts"]:
                index += 1
            if index < len(points) and row["ts"] >= points[index]["from_ts"]:
                sums[points[index]["number"]].append(record_hash(row))
        previous: dict[str, Any] | None = None
        for p in points:
            found["problems"] += [{"number": p["number"], "why": why} for why in
                                  self._problems(p, previous, sums[p["number"]], keys)]  # fmt: skip
            found["missing"] += sum(g["missing"] for g in p["gaps"])
            found["records"] += len(sums[p["number"]])
            previous = p
        return found

    def _problems(
        self,
        p: dict[str, Any],
        previous: dict[str, Any] | None,
        hashes: list[str],
        keys: dict[str, str],
    ) -> list[str]:
        why = []
        text = checkpoint_text(p)
        if hashlib.sha256(text).hexdigest() != p["hash"] or not _signed(
            text, p["signature"], keys.get(p["key_id"], "")
        ):
            why.append("The checkpoint itself was changed.")
        if previous and (
            p["previous"] != previous["hash"]
            or p["number"] != previous["number"] + 1
            or p["from_ts"] != previous["to_ts"]
        ):
            why.append("A checkpoint before it is missing or was replaced.")
        if len(hashes) != p["records"]:
            word = "removed" if len(hashes) < p["records"] else "added"
            why.append(f"{abs(len(hashes) - p['records'])} records were {word} after it was made.")
        elif root_of(hashes) != p["root"]:
            why.append("A record was changed after it was made.")
        if p["gaps"]:
            why.append(
                f"{sum(g['missing'] for g in p['gaps'])} records have a number and never arrived."
            )
        return why

    # --- the independent copy -------------------------------------------------------------------------

    def receiver(self) -> Receiver | None:
        found = self.receivers.named("receiver")
        return found.data if found and found.data.is_enabled else None

    def save_receiver(self, data: Receiver, actor: str) -> Receiver:
        if self.credentials.value(data.credential) is None:
            raise BadRequestError("This credential does not exist.")
        found = self.receivers.named("receiver")
        if found:
            return self.receivers.update(found.id, "receiver", data, actor).data
        return self.receivers.create("receiver", data, actor).data

    def public_key(self) -> dict[str, str]:
        key_id, key = self.signing._current()
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {"id": key_id, "public_key": base64.b64encode(raw).decode()}

    def send(self, client: httpx.Client | None = None, limit: int = 50) -> int:
        """Checkpoints that the receiver has not confirmed, in their order. It answers with the hash."""
        target = self.receiver()
        if target is None:
            return 0
        secret = self.credentials.value(target.credential)
        rows = self.pg.all(
            "SELECT * FROM audit_checkpoints WHERE copied_at IS NULL ORDER BY number LIMIT %s",
            [limit],
        )
        count = 0
        with client or httpx.Client(timeout=15, trust_env=False, follow_redirects=False) as http:
            for row in rows:
                body: dict[str, Any] = {"checkpoint": {**json.loads(checkpoint_text(row)), "hash": row["hash"],
                                                       "signature": row["signature"]}}  # fmt: skip
                if target.with_records:
                    body["records"] = [
                        _plain(r) for r in self.records(row["from_ts"], row["to_ts"])
                    ]
                try:
                    answer = http.post(
                        target.url, json=body, headers={"Authorization": f"Bearer {secret}"}
                    )
                    if answer.status_code != 200 or answer.json().get("hash") != row["hash"]:
                        raise ValueError(
                            f"the receiver answered with {answer.status_code} and did not confirm the checkpoint"
                        )
                except (httpx.HTTPError, ValueError) as exc:
                    self.pg.run(
                        "UPDATE audit_checkpoints SET problem = %s WHERE number = %s",
                        [str(exc)[:500], row["number"]],
                    )
                    raise SealError(
                        f"The independent receiver did not take checkpoint {row['number']}."
                    ) from exc
                self.pg.run(
                    "UPDATE audit_checkpoints SET copied_at = now(), problem = '' WHERE number = %s",
                    [row["number"]],
                )
                count += 1
        return count

    def export(self, start: datetime, end: datetime) -> dict[str, str]:
        """For scripts/verify_audit_log.py on another computer: whole checkpoints only."""
        points = self.points(start, end)
        if not points:
            raise NotFoundError("There is no checkpoint in this period.")
        rows = self.records(points[0]["from_ts"], points[-1]["to_ts"])
        return {
            "checkpoints.json": json.dumps([{**json.loads(checkpoint_text(p)), "hash": p["hash"], "signature": p["signature"]}
                                            for p in points], indent=1),
            "records.ndjson": "".join(json.dumps(_plain(r), ensure_ascii=False) + "\n" for r in rows),
            "keys.json": json.dumps([{"id": k["id"], "public_key": k["public_key"]} for k in self.signing.keys()], indent=1),  # noqa: SIM118
        }  # fmt: skip


class SealError(AppError):
    status_code = 502
    code = "outside_system_error"


def _signed(text: bytes, signature: str, public: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public)).verify(
            base64.b64decode(signature), text
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def _plain(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond // 1000:03}Z"
            if isinstance(v, datetime) else v for k, v in row.items()}  # fmt: skip
