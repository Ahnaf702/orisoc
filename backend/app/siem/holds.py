"""Legal holds, the log of custody, and archives outside of OriSOC.

A hold copies the events that a search finds into a table that deletes nothing, so their retention
ends without them. Events that arrive later are added until the period of the hold is over. A hold
ends only when two people want it to.

The log of custody is a chain: each entry holds the hash of the one before it, and the database
refuses changes. It shows a change of the copies too, because it keeps a sum of every batch.
"""

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

import httpx
from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.clickhouse import Database
from app.core.errors import AppError, BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.credentials import CredentialService
from app.services.semantic import TimeRange
from app.services.signing import SigningService
from app.services.store import Store
from app.siem.logs import LogSearchService
from app.siem.object_storage import S3, StorageError, WebHdfs
from app.siem.query import QueryError, parse_query

logger = logging.getLogger(__name__)
MAX_HELD = 20_000_000
OVERLAP = timedelta(minutes=5)  # events that were being written during the last copy


class HoldInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    reason: str = Field(min_length=10, max_length=2000)
    reference: str = Field(min_length=1, max_length=200)
    query: str = Field(default="", max_length=2000)
    start: datetime
    end: datetime
    case_id: UUID | None = None

    @model_validator(mode="after")
    def _order(self) -> "HoldInput":
        if self.start >= self.end:
            raise ValueError("the period ends before it begins")
        return self


class Hold(BaseModel):
    id: UUID
    name: str
    reason: str
    reference: str
    query: str
    from_ts: datetime
    to_ts: datetime
    case_id: UUID | None
    status: Literal["active", "release_asked", "released"]
    events: int
    copied_to: datetime | None
    created_by: str
    created_at: datetime
    release_by: str
    release_why: str
    released_by: str
    released_at: datetime | None
    problem: str


class Verdict(BaseModel):
    is_intact: bool
    events: int
    problems: list[str]
    checked_at: datetime


class Custody:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    def note(self, subject: str, step: str, actor: str, **details: Any) -> str:
        with self.pg.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext('custody ' || current_tenant()))")
            last = c.execute("SELECT hash FROM custody_log ORDER BY id DESC LIMIT 1").fetchone()
            previous, now = last["hash"] if last else "", datetime.now(UTC)
            plain = json.loads(json.dumps(details, default=str))
            digest = _hash(previous, subject, now, step, actor, plain)
            c.execute(
                "INSERT INTO custody_log (subject, ts, step, actor, details, previous, hash) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                [subject, now, step, actor, Json(plain), previous, digest])  # fmt: skip
        return digest

    def entries(self, subject: str = "", limit: int = 1000) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT id, subject, ts, step, actor, details, previous, hash FROM custody_log "
            "WHERE %(s)s = '' OR subject = %(s)s ORDER BY id DESC LIMIT %(l)s",
            {"s": subject, "l": limit})]  # fmt: skip

    def verify(self) -> tuple[bool, int, int | None]:
        """Whether it is a chain, its length, and the first entry that does not fit."""
        previous, count = "", 0
        for row in self.pg.all("SELECT * FROM custody_log ORDER BY id"):
            count += 1
            wanted = _hash(
                previous, row["subject"], row["ts"], row["step"], row["actor"], row["details"]
            )
            if row["previous"] != previous or row["hash"] != wanted:
                return False, count, row["id"]
            previous = row["hash"]
        return True, count, None


def _hash(previous: str, subject: str, ts: datetime, step: str, actor: str, details: Any) -> str:
    text = json.dumps([previous, subject, ts.astimezone(UTC).isoformat(), step, actor, details],
                      sort_keys=True)  # fmt: skip
    return hashlib.sha256(text.encode()).hexdigest()


class HoldService:
    def __init__(self, pg: Postgres, db: Database, logs: LogSearchService) -> None:
        self.pg, self.db, self.logs = pg, db, logs
        self.custody = Custody(pg)
        self.table = f"{db.analytics}.held_events"

    @staticmethod
    def _read(row: dict[str, Any] | None) -> Hold:
        if row is None:
            raise NotFoundError("This hold does not exist.")
        return Hold(**{k: v for k, v in row.items() if k != "tenant"})

    def all(self) -> list[Hold]:
        return [self._read(r) for r in self.pg.all(
            "SELECT * FROM legal_holds ORDER BY status = 'released', created_at DESC")]  # fmt: skip

    def get(self, hold_id: UUID) -> Hold:
        return self._read(self.pg.one("SELECT * FROM legal_holds WHERE id = %s", [hold_id]))

    def create(self, data: HoldInput, actor: str) -> Hold:
        try:
            parse_query(data.query)
        except QueryError as exc:
            raise BadRequestError(str(exc)) from exc
        count, _ = self._extent(data.query, data.start, data.end)
        if count > MAX_HELD:
            raise BadRequestError(
                f"This would hold {count:,} events. Narrow the search or the period."
            )
        row = self.pg.one(
            "INSERT INTO legal_holds (name, reason, reference, query, from_ts, to_ts, case_id, "
            "created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            [data.name, data.reason, data.reference, data.query, data.start, data.end, data.case_id,
             actor])  # fmt: skip
        hold = self._read(row)
        self.custody.note(f"hold:{hold.id}", "created", actor, name=hold.name, reference=hold.reference,
                          query=hold.query, start=hold.from_ts, end=hold.to_ts)  # fmt: skip
        return self.copy(hold.id, actor)

    def _extent(self, query: str, start: datetime, end: datetime) -> tuple[int, set[str]]:
        where, params = self.logs.where(query, TimeRange(start=start, end=end))
        row = self.db.query(f"SELECT count(), 1 FROM {self.logs.table} WHERE {where}", params).rows[
            0
        ]
        return int(row[0]), set()

    def copy(self, hold_id: UUID, actor: str = "platform") -> Hold:
        """Adds what the hold does not have yet. Events that it has are not copied again."""
        hold = self.get(hold_id)
        if hold.status == "released":
            raise ConflictError("This hold was released.")
        now = datetime.now(UTC)
        where, params = self.logs.where(hold.query, TimeRange(start=hold.from_ts, end=hold.to_ts))
        params = {**params, "hold": str(hold.id), "now": now}
        since = ""
        if hold.copied_to:
            params["since"] = hold.copied_to - OVERLAP
            since = " AND e.received_at >= {since:DateTime64(3, 'UTC')}"
        record = "formatRowNoNewline('JSONEachRow', e.*)"
        try:
            # The select reads with the account that may insert, so nothing passes through here.
            self.db.query(
                f"INSERT INTO {self.table} (hold_id, event_id, timestamp, source_name, sha256, record, "
                "held_at) SELECT {hold:UUID}, e.event_id, e.timestamp, e.source_name, "
                f"lower(hex(SHA256({record}))), {record}, {{now:DateTime64(3, 'UTC')}} "
                f"FROM {self.logs.table} WHERE {where}{since} AND e.event_id NOT IN "
                f"(SELECT event_id FROM {self.table} WHERE hold_id = {{hold:UUID}})",
                params, account="rw",
            )  # fmt: skip
        except AppError as exc:
            self.pg.run("UPDATE legal_holds SET problem = %s WHERE id = %s", [exc.message, hold.id])
            raise
        batch = self._batches(hold.id).get(now.replace(microsecond=now.microsecond // 1000 * 1000))
        if batch:
            self.custody.note(f"hold:{hold.id}", "copied", actor, events=batch[0], sum=batch[1],
                              held_at=_stamp(now))  # fmt: skip
        self.pg.run(
            "UPDATE legal_holds SET events = events + %s, copied_to = %s, problem = '' WHERE id = %s",
            [batch[0] if batch else 0, now, hold.id])  # fmt: skip
        return self.get(hold.id)

    def _batches(self, hold_id: UUID) -> dict[datetime, tuple[int, str]]:
        """For each copy the number of events, and one sum over the sums of its events. The sums are
        calculated from the records, so a record that was changed changes this one."""
        rows = self.db.query(
            "SELECT held_at, count(), lower(hex(SHA256(arrayStringConcat(arraySort(groupArray("
            f"concat(toString(event_id), lower(hex(SHA256(record)))))))))) FROM {self.table} FINAL "
            "WHERE hold_id = {h:UUID} GROUP BY held_at", {"h": str(hold_id)}, account="rw").rows  # fmt: skip
        return {r[0]: (int(r[1]), str(r[2])) for r in rows}

    def follow(self) -> int:
        """For the detector: late events of every hold, until a day after its period."""
        count = 0
        for hold in self.all():
            if hold.status == "released":
                continue
            if hold.copied_to and hold.copied_to > hold.to_ts + timedelta(days=1):
                continue
            try:
                count += self.copy(hold.id).events - hold.events
            except AppError as exc:
                logger.error("hold_copy_failed", extra={"hold": str(hold.id), "error": exc.message})
        return count

    def events(self, hold_id: UUID, limit: int = 1000, offset: int = 0) -> list[dict[str, Any]]:
        self.get(hold_id)
        rows = self.db.query(
            f"SELECT record FROM {self.table} FINAL WHERE hold_id = {{h:UUID}} ORDER BY timestamp, "
            "event_id LIMIT {l:UInt32} OFFSET {o:UInt64}",
            {"h": str(hold_id), "l": limit, "o": offset}, account="rw").rows  # fmt: skip
        return [json.loads(r[0]) for r in rows]

    def verify(self, hold_id: UUID, actor: str) -> Verdict:
        """Compares the copies with what the log of custody says about each batch."""
        hold = self.get(hold_id)
        subject = f"hold:{hold.id}"
        intact, _, broken = self.custody.verify()
        problems = [] if intact else [f"The log of custody does not fit from entry {broken} on."]
        found = {_stamp(k): v for k, v in self._batches(hold.id).items()}
        wanted = {e["details"]["held_at"]: e["details"] for e in self.custody.entries(subject, 100_000)
                  if e["step"] == "copied"}  # fmt: skip
        for stamp, details in wanted.items():
            count, digest = found.pop(stamp, (0, ""))
            if count != details["events"]:
                problems.append(
                    f"Of the copy of {stamp}, {count:,} of {details['events']:,} events exist."
                )
            elif digest != details["sum"]:
                problems.append(f"Events of the copy of {stamp} were changed.")
        problems += [f"There are events of a copy that nobody noted ({s})." for s in found]
        total = sum(d["events"] for d in wanted.values())
        self.custody.note(subject, "verified", actor, intact=not problems, problems=problems)
        return Verdict(
            is_intact=not problems, events=total, problems=problems, checked_at=datetime.now(UTC)
        )

    def ask_release(self, hold_id: UUID, why: str, actor: str) -> Hold:
        if not self.pg.run(
            "UPDATE legal_holds SET status = 'release_asked', release_by = %s, release_why = %s "
            "WHERE id = %s AND status = 'active'", [actor, why, hold_id],
        ):  # fmt: skip
            raise ConflictError("This hold is not active.")
        self.custody.note(f"hold:{hold_id}", "release_asked", actor, why=why)
        return self.get(hold_id)

    def decide_release(self, hold_id: UUID, actor: str, *, approve: bool, is_same: bool) -> Hold:
        hold = self.get(hold_id)
        if hold.status != "release_asked":
            raise ConflictError("Nobody asked to release this hold.")
        if approve and is_same:
            raise ForbiddenError("Somebody else has to approve the release.")
        if not approve:
            self.pg.run("UPDATE legal_holds SET status = 'active', release_by = '', release_why = '' "
                        "WHERE id = %s", [hold_id])  # fmt: skip
            self.custody.note(f"hold:{hold_id}", "release_refused", actor)
            return self.get(hold_id)
        self.custody.note(
            f"hold:{hold_id}", "released", actor, asked_by=hold.release_by, events=hold.events
        )
        self.pg.run("UPDATE legal_holds SET status = 'released', released_by = %s, released_at = now() "
                    "WHERE id = %s", [actor, hold_id])  # fmt: skip
        self.db.query(f"ALTER TABLE {self.table} DELETE WHERE hold_id = {{h:UUID}}",
                      {"h": str(hold_id)}, account="rw")  # fmt: skip
        return self.get(hold_id)


def _stamp(value: datetime) -> str:
    return (
        value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"
    )


# --- archives ------------------------------------------------------------------------------------


class ArchiveTarget(BaseModel):
    """A place outside of OriSOC. It is off until somebody turns it on."""

    model_config = ConfigDict(extra="forbid")
    kind: Literal["s3", "webhdfs"] = "s3"
    is_enabled: bool = False
    endpoint: str = Field(max_length=500)
    bucket: str = Field(default="", max_length=63, pattern=r"^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])?$")
    region: str = Field(default="us-east-1", max_length=40, pattern=r"^[a-z0-9-]+$")
    folder: str = Field(default="orisoc", max_length=300, pattern=r"^[A-Za-z0-9_./=-]*$")
    username: str = Field(default="", max_length=200)  # the access key, or the user of HDFS
    credential: str = Field(default="", max_length=100)  # the secret key, a name in credentials
    keep_days: int = Field(default=365, ge=0, le=36_500)  # 0: without a lock
    mode: Literal["COMPLIANCE", "GOVERNANCE"] = "COMPLIANCE"

    @model_validator(mode="after")
    def _complete(self) -> "ArchiveTarget":
        if self.kind == "s3" and not (self.bucket and self.username and self.credential):
            raise ValueError("S3 needs a bucket, an access key and a credential")
        if self.kind == "webhdfs" and not self.username:
            raise ValueError("HDFS needs a user")
        return self


class ArchiveService:
    def __init__(
        self, pg: Postgres, credentials: CredentialService, signing: SigningService,
        transport: httpx.BaseTransport | None = None,
    ) -> None:  # fmt: skip
        self.pg, self.credentials, self.signing, self._transport = (
            pg,
            credentials,
            signing,
            transport,
        )
        self.targets = Store(pg, "archive_target", ArchiveTarget, "archive")
        self.custody = Custody(pg)

    def _open(self, target: ArchiveTarget) -> S3 | WebHdfs:
        secret = self.credentials.value(target.credential) if target.credential else ""
        if target.credential and not secret:
            raise BadRequestError(f"There is no credential named {target.credential}.")
        if target.kind == "s3":
            return S3(target.endpoint, target.bucket, target.region, target.username, secret or "",
                      transport=self._transport)  # fmt: skip
        return WebHdfs(target.endpoint, target.folder, target.username, token=secret or "",
                       transport=self._transport)  # fmt: skip

    def store(
        self, target_id: UUID, subject: str, name: str, data: bytes, actor: str
    ) -> dict[str, Any]:
        """Writes once, reads it back, and says whether the storage really locked it."""
        record = self.targets.get(target_id)
        target = record.data
        if not target.is_enabled:
            raise BadRequestError("This archive is turned off.")
        now = datetime.now(UTC)
        digest = hashlib.sha256(data).hexdigest()
        path = f"{self.pg.tenant}/{now:%Y/%m}/{digest[:12]}-{name}"
        until = (
            now + timedelta(days=target.keep_days)
            if target.keep_days and target.kind == "s3"
            else None
        )
        store = self._open(target)
        try:
            if isinstance(store, S3):
                path = f"{target.folder.strip('/')}/{path}".lstrip("/")
                if store.exists(path):
                    raise ConflictError("This is in the archive already.")
                store.put(path, data, keep_until=until, mode=target.mode)
                lock = store.lock(path) if until else None
                is_locked = bool(until and lock and lock.mode == target.mode and lock.until
                                 and lock.until >= until - timedelta(seconds=2))  # fmt: skip
            else:
                store.put(path, data)
                is_locked = False
            if hashlib.sha256(store.get(path)).hexdigest() != digest:
                raise StorageError("The archive holds something else than what was sent.", "config")
        finally:
            store.close()
        row = self.pg.one(
            "INSERT INTO evidence_archives (subject, target, object, sha256, bytes, keep_until, "
            "is_locked, created_by, verified_at, verdict) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now(), "
            "%s) RETURNING *",
            [subject, record.name, path, digest, len(data), until, is_locked, actor,
             "intact" if is_locked or not until else "intact, but the storage did not lock it"],
        )  # fmt: skip
        self.custody.note(subject, "archived", actor, target=record.name, object=path, sha256=digest,
                          keep_until=until, locked=is_locked)  # fmt: skip
        return {k: v for k, v in dict(row or {}).items() if k != "tenant"}

    def all(self, subject: str = "") -> list[dict[str, Any]]:
        return [{k: v for k, v in r.items() if k != "tenant"} for r in self.pg.all(
            "SELECT * FROM evidence_archives WHERE %(s)s = '' OR subject = %(s)s "
            "ORDER BY created_at DESC LIMIT 500", {"s": subject})]  # fmt: skip

    def verify(self, archive_id: UUID, actor: str) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM evidence_archives WHERE id = %s", [archive_id])
        if row is None:
            raise NotFoundError("This archive does not exist.")
        target = self.targets.named(row["target"])
        if target is None:
            raise NotFoundError("The place of this archive is not set up any more.")
        store = self._open(target.data)
        try:
            same = hashlib.sha256(store.get(row["object"])).hexdigest() == row["sha256"]
            verdict = "intact" if same else "changed"
        except StorageError as exc:
            verdict = f"not readable: {exc.message}"
        finally:
            store.close()
        self.pg.run("UPDATE evidence_archives SET verified_at = now(), verdict = %s WHERE id = %s",
                    [verdict, archive_id])  # fmt: skip
        self.custody.note(
            row["subject"], "archive_verified", actor, object=row["object"], verdict=verdict
        )
        return {"id": archive_id, "verdict": verdict}
