"""Batch imports: parse, validate, store, and report every rejected record."""

import csv
import hashlib
import io
import json
import logging
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.config import Settings
from app.core.errors import AppError, BadRequestError, NotFoundError
from app.services.event_schemas import SchemaRegistry
from app.services.records import EVENT_COLUMNS, RecordError, build_row

logger = logging.getLogger(__name__)

FileFormat = Literal["json", "ndjson", "csv"]
BATCH_NAMESPACE = UUID("5d2f0f0a-6a6e-4d0e-9c0e-0b1c7e3f5a10")
RAW_PREVIEW_CHARS = 2000
REPORT_REJECTS = 50

_BATCH_COLUMNS = [
    "batch_id", "idempotency_key", "origin", "file_name", "format", "status", "received",
    "accepted", "rejected", "error", "actor_email", "started_at", "finished_at", "version",
]  # fmt: skip


@dataclass(frozen=True)
class ParsedRow:
    number: int
    record: dict[str, Any]
    error: str | None = None
    raw: str | None = None


class RejectedRecord(BaseModel):
    row_number: int
    errors: list[str]
    raw: str


class ErrorCount(BaseModel):
    error: str
    count: int


class BatchReport(BaseModel):
    batch_id: UUID
    status: Literal["processing", "completed", "failed", "validated"]
    origin: str
    file_name: str
    format: str
    received: int
    accepted: int
    rejected: int
    error: str = ""
    actor_email: str
    started_at: datetime
    finished_at: datetime
    duplicate: bool = False
    error_summary: list[ErrorCount] = []
    rejected_sample: list[RejectedRecord] = []


@dataclass
class _Progress:
    received: int = 0
    accepted: int = 0
    rejected: int = 0
    stored_rejects: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    sample: list[RejectedRecord] = field(default_factory=list)
    pending_rejects: list[list[Any]] = field(default_factory=list)


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _load_json(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_refuse_constant)
    except (ValueError, RecursionError) as exc:
        raise BadRequestError(f"The file is not valid JSON: {exc}") from exc


def parse_events(items: Iterable[Any]) -> Iterator[ParsedRow]:
    for number, item in enumerate(items, start=1):
        if isinstance(item, dict):
            yield ParsedRow(number, item)
        else:
            yield ParsedRow(number, {}, "record: must be a JSON object", repr(item))


def _parse_ndjson(text: str) -> Iterator[ParsedRow]:
    for number, line in enumerate(io.StringIO(text), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line, parse_constant=_refuse_constant)
        except (ValueError, RecursionError):
            yield ParsedRow(number, {}, "record: is not valid JSON", line.strip())
            continue
        if isinstance(item, dict):
            yield ParsedRow(number, item)
        else:
            yield ParsedRow(number, {}, "record: must be a JSON object", line.strip())


def _csv_record(row: dict[str, str]) -> dict[str, Any]:
    """Empty cells count as missing. Properties come as JSON or as properties.<name> columns."""
    record: dict[str, Any] = {}
    properties: dict[str, Any] = {}
    for key, value in row.items():
        if value.strip() == "":
            continue
        if key == "properties":
            loaded = json.loads(value, parse_constant=_refuse_constant)
            if not isinstance(loaded, dict):
                raise ValueError("properties: must be a JSON object")
            properties.update(loaded)
        elif key.startswith("properties."):
            properties[key.removeprefix("properties.")] = value
        else:
            record[key] = value
    if properties:
        record["properties"] = properties
    return record


def _parse_csv(text: str) -> Iterator[ParsedRow]:
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    try:
        header = [name.strip() for name in reader.fieldnames or []]
    except csv.Error as exc:
        raise BadRequestError(f"The CSV header could not be read: {exc}") from exc
    if missing := [name for name in ("event_name", "timestamp") if name not in header]:
        raise BadRequestError(f"The CSV header is missing: {', '.join(missing)}.")
    if len(set(header)) != len(header):
        raise BadRequestError("The CSV header has duplicate column names.")
    reader.fieldnames = header

    def rows() -> Iterator[ParsedRow]:
        number = 1  # the header is row 1, so numbers match a spreadsheet
        while True:
            number += 1
            try:
                row = next(reader)
            except StopIteration:
                return
            except csv.Error as exc:
                yield ParsedRow(number, {}, f"record: could not be read: {exc}", "")
                continue
            if None in row or None in row.values():
                yield ParsedRow(
                    number, {}, "record: has a different number of columns than the header",
                    json.dumps(list(row.values()), default=str),
                )  # fmt: skip
                continue
            try:
                yield ParsedRow(number, _csv_record(row))
            except (ValueError, RecursionError):
                yield ParsedRow(
                    number, {}, "properties: must be a JSON object", json.dumps(row, default=str)
                )

    return rows()


def detect_format(file_name: str) -> FileFormat:
    suffix = file_name.rsplit(".", 1)[-1].lower() if "." in file_name else ""
    formats: dict[str, FileFormat] = {
        "csv": "csv", "json": "json", "ndjson": "ndjson", "jsonl": "ndjson",
    }  # fmt: skip
    if suffix not in formats:
        raise BadRequestError("Use a .json, .ndjson, .jsonl or .csv file.")
    return formats[suffix]


def parse_file(content: bytes, file_format: FileFormat) -> Iterator[ParsedRow]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BadRequestError("The file must be UTF-8 text.") from exc
    if not text.strip():
        raise BadRequestError("The file is empty.")
    if file_format == "csv":
        return _parse_csv(text)
    if file_format == "ndjson":
        return _parse_ndjson(text)
    data = _load_json(text)
    if isinstance(data, dict):
        data = data.get("events")
    if not isinstance(data, list):
        raise BadRequestError('Expected a JSON array, or an object with an "events" array.')
    return parse_events(data)


def content_key(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


class IngestionService:
    def __init__(self, db: Database, registry: SchemaRegistry, settings: Settings) -> None:
        self.db = db
        self.registry = registry
        self.settings = settings

    def ingest(
        self,
        rows: Iterable[ParsedRow],
        *,
        actor_email: str,
        origin: str,
        file_format: str,
        file_name: str = "",
        idempotency_key: str | None = None,
        dry_run: bool = False,
    ) -> BatchReport:
        key = idempotency_key or f"random:{uuid4()}"
        batch_id = uuid5(BATCH_NAMESPACE, key)
        if not dry_run and (previous := self._completed(batch_id)):
            previous.duplicate = True
            return previous

        now = datetime.now(UTC)
        report = BatchReport(
            batch_id=batch_id, status="processing", origin=origin, file_name=file_name[:255],
            format=file_format, received=0, accepted=0, rejected=0, actor_email=actor_email,
            started_at=now, finished_at=now,
        )  # fmt: skip
        if not dry_run:
            self._save(report, key)

        progress = _Progress()
        try:
            self._process(rows, batch_id, now, progress, dry_run=dry_run)
        except Exception as exc:
            self._finish(report, progress, "failed")
            report.error = exc.message if isinstance(exc, AppError) else "The import stopped."
            if not dry_run:
                self._save(report, key)
            raise
        self._finish(report, progress, "validated" if dry_run else "completed")
        if not dry_run:
            self._save(report, key)
        logger.info(
            "ingest_finished",
            extra={"batch_id": str(batch_id), "accepted": report.accepted,
                   "rejected": report.rejected, "dry_run": dry_run},
        )  # fmt: skip
        return report

    def _process(
        self,
        rows: Iterable[ParsedRow],
        batch_id: UUID,
        now: datetime,
        progress: _Progress,
        *,
        dry_run: bool,
    ) -> None:
        schemas = self.registry.all(fresh=True)
        chunk: list[list[Any]] = []
        chunk_index = 0
        in_chunk = 0
        seen: set[UUID] = set()
        for row in rows:
            progress.received += 1
            in_chunk += 1
            try:
                if row.error:
                    raise RecordError([row.error])
                built = build_row(
                    row.record, row_number=row.number, schemas=schemas, batch_id=batch_id, now=now
                )
                if built[0] in seen:
                    raise RecordError(["event_id: appears more than once in this import"])
                seen.add(built[0])
                chunk.append(built)
            except RecordError as exc:
                self._reject(progress, row, exc.errors, batch_id, dry_run=dry_run)
            if in_chunk >= self.settings.ingest_chunk_rows:
                self._flush(chunk, batch_id, chunk_index, progress, dry_run=dry_run)
                chunk, in_chunk, chunk_index = [], 0, chunk_index + 1
        self._flush(chunk, batch_id, chunk_index, progress, dry_run=dry_run)
        self._flush_rejects(progress, batch_id, dry_run=dry_run)
        if progress.received == 0:
            raise BadRequestError("The import has no records.")

    def _flush(
        self,
        chunk: list[list[Any]],
        batch_id: UUID,
        index: int,
        progress: _Progress,
        *,
        dry_run: bool,
    ) -> None:
        if chunk and not dry_run:
            # The token covers the content too: a retry that validates differently must not
            # be mistaken for the chunk that is already stored.
            digest = hashlib.sha256(repr(chunk).encode()).hexdigest()[:16]
            self.db.insert(
                f"{self.db.analytics}.events", chunk, EVENT_COLUMNS,
                dedup_token=f"{batch_id}:{index}:{digest}",
            )  # fmt: skip
        progress.accepted += len(chunk)

    def _reject(
        self,
        progress: _Progress,
        row: ParsedRow,
        errors: list[str],
        batch_id: UUID,
        *,
        dry_run: bool,
    ) -> None:
        progress.rejected += 1
        progress.reasons.update(errors)
        raw = row.raw if row.raw is not None else json.dumps(row.record, default=str)
        raw = raw[:RAW_PREVIEW_CHARS]
        if len(progress.sample) < REPORT_REJECTS:
            progress.sample.append(RejectedRecord(row_number=row.number, errors=errors, raw=raw))
        if progress.stored_rejects < self.settings.max_stored_rejects:
            progress.stored_rejects += 1
            progress.pending_rejects.append([batch_id, row.number, errors, raw])
            if len(progress.pending_rejects) >= 1000:
                self._flush_rejects(progress, batch_id, dry_run=dry_run)

    def _flush_rejects(self, progress: _Progress, batch_id: UUID, *, dry_run: bool) -> None:
        if progress.pending_rejects and not dry_run:
            self.db.insert(
                f"{self.db.app}.rejected_records", progress.pending_rejects,
                ["batch_id", "row_number", "errors", "raw"],
            )  # fmt: skip
        progress.pending_rejects = []

    @staticmethod
    def _finish(
        report: BatchReport,
        progress: _Progress,
        status: Literal["completed", "failed", "validated"],
    ) -> None:
        report.status = status
        report.received = progress.received
        report.accepted = progress.accepted
        report.rejected = progress.rejected
        report.finished_at = datetime.now(UTC)
        report.error_summary = [
            ErrorCount(error=e, count=c) for e, c in progress.reasons.most_common(10)
        ]
        report.rejected_sample = progress.sample

    def _save(self, r: BatchReport, key: str) -> None:
        row = [
            r.batch_id, key, r.origin, r.file_name, r.format, r.status, r.received, r.accepted,
            r.rejected, r.error, r.actor_email, r.started_at, r.finished_at, time.time_ns(),
        ]  # fmt: skip
        self.db.insert(f"{self.db.app}.ingest_batches", [row], _BATCH_COLUMNS)

    def record(self, report: BatchReport, key: str) -> None:
        """Remember an import that did not go through ingest(), such as demo logs."""
        self._save(report, key)

    def _select(self, where: str, params: dict[str, Any]) -> list[BatchReport]:
        fields = ", ".join(c for c in _BATCH_COLUMNS if c not in ("idempotency_key", "version"))
        result = self.db.query(
            f"SELECT {fields} FROM {self.db.app}.ingest_batches FINAL {where}",
            params,
            account="rw",
        )
        return [BatchReport(**row) for row in result.dicts()]

    def _completed(self, batch_id: UUID) -> BatchReport | None:
        found = self._select(
            "WHERE batch_id = {id:UUID} AND status = 'completed'", {"id": str(batch_id)}
        )
        return found[0] if found else None

    def recent(self, limit: int = 50) -> list[BatchReport]:
        return self._select("ORDER BY started_at DESC LIMIT {limit:UInt32}", {"limit": limit})

    def get(self, batch_id: UUID) -> BatchReport:
        found = self._select("WHERE batch_id = {id:UUID}", {"id": str(batch_id)})
        if not found:
            raise NotFoundError("There is no import with this id.")
        found[0].rejected_sample = self.rejects(batch_id, REPORT_REJECTS)
        return found[0]

    def rejects(self, batch_id: UUID, limit: int) -> list[RejectedRecord]:
        # A failed import that is retried stores its rejects again, so keep one per row.
        result = self.db.query(
            f"SELECT row_number, any(errors) AS errors, any(raw) AS raw "
            f"FROM {self.db.app}.rejected_records WHERE batch_id = {{id:UUID}} "
            "GROUP BY row_number ORDER BY row_number LIMIT {limit:UInt32}",
            {"id": str(batch_id), "limit": limit},
            account="rw",
        )
        return [RejectedRecord(**row) for row in result.dicts()]

    def has_origin(self, origin: str) -> bool:
        return bool(
            self._select(
                "WHERE origin = {o:String} AND status = 'completed' LIMIT 1", {"o": origin}
            )
        )
