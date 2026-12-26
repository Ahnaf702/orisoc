"""Log intake for agents and cloud forwarders, and log search for analysts."""

import gzip
import zlib
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID, uuid4, uuid5

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from app.api.deps import Context, Services, ServicesDep, client_ip, require
from app.core.errors import BadRequestError, PayloadTooLargeError, RateLimitedError
from app.services.csv_export import csv_response
from app.siem.logs import FieldValues, LogPage, LogQuery
from app.siem.pipeline import NAMESPACE, Incoming, Source, split_body
from app.siem.schema import FIELDS

router = APIRouter(prefix="/logs", tags=["security logs"])
Reader = Annotated[Context, Depends(require("logs:read"))]
CHUNK = 10_000


class IntakeResult(BaseModel):
    received: int
    parsed: int
    partial: int
    unparsed: int


async def _read_body(request: Request, limit: int) -> bytes:
    """The body, up to a limit that also holds after decompression."""
    parts, size = [], 0
    async for part in request.stream():
        size += len(part)
        if size > limit:
            raise PayloadTooLargeError("The request is too large. Send smaller batches.")
        parts.append(part)
    body = b"".join(parts)
    encoding = request.headers.get("content-encoding", "").strip().lower()
    if encoding in ("", "identity"):
        return body
    if encoding != "gzip":
        raise BadRequestError("Use gzip, or send the request without compression.")
    try:
        inflater = zlib.decompressobj(wbits=31)
        plain = inflater.decompress(body, limit + 1)
    except (zlib.error, gzip.BadGzipFile) as exc:
        raise BadRequestError("The request is not valid gzip.") from exc
    if len(plain) > limit:
        raise PayloadTooLargeError("The request is too large. Send smaller batches.")
    return plain


def _store(
    services: Services, source: Source, body: bytes, sender: str, key: str | None
) -> IntakeResult:
    records = split_body(body)
    if not records:
        raise BadRequestError("The request has no log records.")
    if not services.limiter.allow(len(records)):
        raise RateLimitedError("This tenant sends more events per second than it may.")
    now = datetime.now(UTC)
    result = IntakeResult(received=len(records), parsed=0, partial=0, unparsed=0)
    # With a key, a repeated request gets the same ids, and ClickHouse drops the repeat.
    request_id = uuid5(NAMESPACE, f"{source.name}:{key}") if key else uuid4()
    for index in range(0, len(records), CHUNK):
        batch_id = uuid5(request_id, str(index))
        items = [
            Incoming(record, now, sender="", source=source)
            for record in records[index : index + CHUNK]
        ]
        batch = services.pipeline.store(items, batch_id)
        result.parsed += batch.parsed
        result.partial += batch.partial
        result.unparsed += batch.failed
    return result


@router.post("")
async def intake(
    request: Request,
    control: ServicesDep,
    authorization: Annotated[str, Header()] = "",
    x_orisoc_key: Annotated[str, Header()] = "",
    x_vigitara_key: Annotated[str, Header(include_in_schema=False)] = "",
    idempotency_key: Annotated[str | None, Header(max_length=200)] = None,
) -> IntakeResult:
    """Send logs with the key of an HTTP source, as `Authorization: Bearer ori_...` or in
    `X-OriSOC-Key`. The body is JSON, one JSON object per line, or plain log lines. gzip is
    accepted. Records that cannot be parsed are stored as they are."""
    key = x_orisoc_key or x_vigitara_key or authorization.removeprefix("Bearer ").strip()
    # The key is checked before the body is read, so strangers cannot use up memory.
    services = await run_in_threadpool(control.platform.for_key, key)
    source = await run_in_threadpool(services.pipeline.source_for_key, key)
    body = await _read_body(request, services.settings.max_log_body_bytes)
    return await run_in_threadpool(
        _store, services, source, body, client_ip(request), idempotency_key
    )


@router.post("/search")
def search(context: Reader, query: LogQuery) -> LogPage:
    return context.services.logs.search(query)


@router.post("/values")
def values(
    context: Reader, query: LogQuery, field: Annotated[str, Query(max_length=60)],
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
) -> FieldValues:  # fmt: skip
    """The most common values of one field."""
    return context.services.logs.top_values(query.query, query.range, field, limit)


@router.post("/export")
def export(
    context: Annotated[Context, Depends(require("exports:read"))], query: LogQuery
) -> StreamingResponse:
    limit = context.services.settings.export_max_rows
    columns, rows = context.services.logs.export(query, limit)
    context.audit("export.logs", max_rows=limit, query=query.model_dump(mode="json"))
    return csv_response("security-events.csv", columns, rows)


@router.get("/fields")
def fields(context: Reader) -> list[dict[str, Any]]:
    return [
        {"name": name, "type": f.type, "description": f.description, "groupable": f.groupable}
        for name, f in FIELDS.items()
    ]


@router.get("/{event_id}")
def get_event(context: Reader, event_id: UUID, timestamp: datetime | None = None) -> dict[str, Any]:
    event = context.services.logs.get(event_id, timestamp)
    context.audit("log.view", resource=str(event_id))
    return event
