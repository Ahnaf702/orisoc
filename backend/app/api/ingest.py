from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Header, Query, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.core.errors import ConflictError, NotFoundError, PayloadTooLargeError
from app.services.csv_export import csv_response
from app.services.event_schemas import EVENT_NAME, EventSchema, EventSchemaInput
from app.services.ingestion import (
    BatchReport,
    content_key,
    detect_format,
    parse_events,
    parse_file,
)
from app.services.sample_data import DATASETS, Generator
from app.siem import demo

router = APIRouter(tags=["data"])
Importer = Annotated[Context, Depends(require("ingest:write"))]
SchemaReader = Annotated[Context, Depends(require("schemas:read"))]
SchemaWriter = Annotated[Context, Depends(require("schemas:write"))]


class EventBatch(BaseModel):
    """Events are checked one by one, so a bad record never blocks the good ones."""

    model_config = ConfigDict(extra="forbid")
    events: list[Any] = Field(min_length=1)


def _audit(context: Context, report: BatchReport, action: str) -> None:
    context.audit(
        action, resource=str(report.batch_id), accepted=report.accepted, rejected=report.rejected,
        duplicate=report.duplicate, file_name=report.file_name,
    )  # fmt: skip


@router.post("/ingest/events")
def ingest_events(
    context: Importer,
    batch: EventBatch,
    idempotency_key: Annotated[str | None, Header(max_length=200)] = None,
) -> BatchReport:
    """Send events as JSON. Repeat a request with the same Idempotency-Key to retry safely."""
    limit = context.services.settings.max_json_events
    if len(batch.events) > limit:
        raise PayloadTooLargeError(f"Send at most {limit:,} events per request, or upload a file.")
    key = f"user:{context.user.id}:{idempotency_key}" if idempotency_key else None
    report = context.services.ingestion.ingest(
        parse_events(batch.events), actor_email=context.user.email, origin="api",
        file_format="json", idempotency_key=key,
    )  # fmt: skip
    _audit(context, report, "ingest.events")
    return report


@router.post("/ingest/files")
def ingest_file(
    context: Importer,
    file: Annotated[UploadFile, File()],
    dry_run: Annotated[bool, Form()] = False,
) -> BatchReport:
    """Import a .json, .ndjson, .jsonl or .csv file. The same file is only imported once."""
    file_format = detect_format(file.filename or "")
    limit = context.services.settings.max_upload_bytes
    content = file.file.read(limit + 1)
    if len(content) > limit:
        raise PayloadTooLargeError(f"The file is larger than {limit // (1024 * 1024)} MB.")
    report = context.services.ingestion.ingest(
        parse_file(content, file_format), actor_email=context.user.email, origin="file",
        file_format=file_format, file_name=file.filename or "",
        idempotency_key=content_key(content), dry_run=dry_run,
    )  # fmt: skip
    if not dry_run:
        _audit(context, report, "ingest.file")
    return report


@router.get("/ingest/batches")
def list_batches(
    context: Importer, limit: Annotated[int, Query(ge=1, le=200)] = 50
) -> list[BatchReport]:
    return context.services.ingestion.recent(limit)


@router.get("/ingest/batches/{batch_id}")
def get_batch(context: Importer, batch_id: UUID) -> BatchReport:
    return context.services.ingestion.get(batch_id)


@router.get("/ingest/batches/{batch_id}/rejects.csv")
def rejected_records(context: Importer, batch_id: UUID) -> Any:
    service = context.services.ingestion
    service.get(batch_id)
    rows = service.rejects(batch_id, context.services.settings.max_stored_rejects)
    context.audit("export.rejects", resource=str(batch_id))
    return csv_response(
        "rejected-records.csv", ["row_number", "errors", "record"],
        ([r.row_number, "; ".join(r.errors), r.raw] for r in rows),
    )  # fmt: skip


@router.get("/schemas")
def list_schemas(context: SchemaReader) -> list[EventSchema]:
    return list(context.services.schemas.all(fresh=True).values())


class NewEventSchema(EventSchemaInput):
    event_name: str = Field(pattern=EVENT_NAME)


@router.post("/schemas", status_code=201)
def create_schema(context: SchemaWriter, data: NewEventSchema) -> EventSchema:
    fields = EventSchemaInput(**data.model_dump(exclude={"event_name"}))
    schema = context.services.schemas.create(data.event_name, fields, context.user.email)
    context.audit("schema.create", resource=data.event_name, definition=data.model_dump())
    return schema


@router.put("/schemas/{event_name}")
def update_schema(
    context: SchemaWriter, event_name: str, data: EventSchemaInput,
    apply_retention_to_existing: bool = False,
) -> EventSchema:  # fmt: skip
    """New events use the change at once. Stored events keep their retention period unless
    apply_retention_to_existing is true. Shortening it deletes the events that are too old."""
    before = context.services.schemas.get(event_name)
    schema = context.services.schemas.update(event_name, data, context.user.email)
    if apply_retention_to_existing:
        context.services.schemas.apply_retention(schema)
    context.audit(
        "schema.update", resource=event_name, version=schema.schema_version,
        retention_days=[before.retention_days, schema.retention_days],
        applied_to_existing=apply_retention_to_existing,
    )  # fmt: skip
    return schema


class DatasetInfo(BaseModel):
    name: str
    title: str
    description: str
    approximate_events: int
    loaded: bool


@router.get("/datasets")
def list_datasets(context: SchemaReader) -> list[DatasetInfo]:
    return [
        DatasetInfo(
            name=d.name, title=d.title, description=d.description,
            approximate_events=d.days * d.events_per_day,
            loaded=context.services.ingestion.has_origin(f"dataset:{d.name}"),
        )
        for d in DATASETS.values()
    ] + [
        DatasetInfo(
            name=demo.NAME, title=demo.TITLE, description=demo.DESCRIPTION,
            approximate_events=demo.APPROXIMATE_EVENTS,
            loaded=context.services.ingestion.has_origin(f"dataset:{demo.NAME}"),
        )
    ]  # fmt: skip


@router.post("/datasets/{name}/load")
def load_dataset(context: SchemaWriter, name: str) -> BatchReport:
    if name == demo.NAME:
        if context.services.ingestion.has_origin(f"dataset:{name}"):
            raise ConflictError("This sample dataset is already loaded.")
        report = demo.load(context.services, context.user.email)
        _audit(context, report, "dataset.load")
        return report
    if name not in DATASETS:
        raise NotFoundError("There is no sample dataset with this name.")
    origin = f"dataset:{name}"
    if context.services.ingestion.has_origin(origin):
        raise ConflictError("This sample dataset is already loaded.")
    report = context.services.ingestion.ingest(
        parse_events(Generator(DATASETS[name]).events()), actor_email=context.user.email,
        origin=origin, file_format="generated", file_name=name, idempotency_key=origin,
    )  # fmt: skip
    _audit(context, report, "dataset.load")
    return report
