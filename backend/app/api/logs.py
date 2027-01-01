"""Log intake for agents and cloud forwarders, and log search for analysts."""

import base64
import gzip
import hmac
import json
import re
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID, uuid4, uuid5

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.api.deps import Context, Services, ServicesDep, require
from app.core.errors import (
    ApprovalNeededError,
    AuthenticationError,
    BadRequestError,
    PayloadTooLargeError,
    RateLimitedError,
)
from app.services.csv_export import csv_response
from app.siem import trace
from app.siem.alerts import Alert
from app.siem.inputs import InputService
from app.siem.logs import FieldValues, LogPage, LogQuery
from app.siem.pipeline import NAMESPACE, Incoming, Source, split_body
from app.siem.schema import FIELDS

router = APIRouter(prefix="/logs", tags=["security logs"])
hooks_router = APIRouter(prefix="/hooks", tags=["security logs"])
collector_router = APIRouter()  # at the address that other products expect
HOOKS = "/api/v1/hooks"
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
    services: Services, source: Source, records: Sequence[str | dict[str, Any]], key: str | None
) -> IntakeResult:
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
    return await run_in_threadpool(_store, services, source, split_body(body), idempotency_key)


# --- webhooks ---


def _signed(services: Services, source: Source, request: Request, body: bytes) -> None:
    """The HMAC-SHA256 of the body. Senders write it as hex or base64, often with a version in
    front, and some send several while they change the secret: "v1=ab12...,v1=cd34..."."""
    header, _, credential = source.signature.partition(" ")
    if not header:
        return
    secret = services.credentials.value(credential)
    if secret:
        digest = hmac.new(secret.encode(), body, "sha256").digest()
        good = (digest.hex(), base64.b64encode(digest).decode())
        given = re.split(r"[,\s]+", request.headers.get(header, ""))
        for value in given[:10]:
            bare = re.sub(r"^(?:sha256|hmac-sha256|v\d)=", "", value, flags=re.I)
            if any(hmac.compare_digest(bare.encode(), g.encode()) for g in good):
                return
    message = f"A request without a valid signature in {header} was refused."
    InputService(services.pg).log(source.name, "auth", message)
    raise AuthenticationError("The signature of this request is missing or wrong.")


@hooks_router.post("/{key}")
async def webhook(request: Request, control: ServicesDep, key: str) -> IntakeResult:
    """For products that can only call an address. The key of an HTTP source is a part of it, so
    treat the whole address as a secret. The source can also ask for a signature."""
    services = await run_in_threadpool(control.platform.for_key, key)
    source = await run_in_threadpool(services.pipeline.source_for_key, key)
    body = await _read_body(request, services.settings.max_log_body_bytes)
    await run_in_threadpool(_signed, services, source, request, body)
    return await run_in_threadpool(_store, services, source, split_body(body), None)


@hooks_router.get("/{key}")
def verify_webhook(
    control: ServicesDep, key: str,
    x_okta_verification_challenge: Annotated[str, Header(max_length=500)] = "",
) -> dict[str, str]:  # fmt: skip
    """Some products check an address before they use it."""
    control.platform.for_key(key).pipeline.source_for_key(key)
    return {"verification": x_okta_verification_challenge}


# --- HTTP Event Collector ---


def _hec_records(body: bytes) -> list[str | dict[str, Any]]:
    """{"event": ..., "host": ..., "time": ...}, one after the other with or without line breaks."""
    text, decoder = body.decode("utf-8", errors="replace").strip(), json.JSONDecoder()
    records: list[str | dict[str, Any]] = []
    position = 0
    while position < len(text):
        try:
            item, position = decoder.raw_decode(text, position)
        except (ValueError, RecursionError) as exc:
            raise BadRequestError("Invalid data format") from exc
        while position < len(text) and text[position] in " \t\r\n,":
            position += 1
        if not isinstance(item, dict) or item.get("event") in (None, ""):
            raise BadRequestError("Event field is required")
        about = {"hostname": item.get("host"), "timestamp": item.get("time")}
        about = {k: v for k, v in about.items() if v not in (None, "")}
        event = item["event"]
        if isinstance(event, dict):
            extra = item.get("fields")
            records.append({**about, **(extra if isinstance(extra, dict) else {}), **event})
        else:
            records.append({"message": str(event), **about})
    return records


@collector_router.post("/services/collector", include_in_schema=False)
@collector_router.post("/services/collector/event", include_in_schema=False)
@collector_router.post("/services/collector/event/1.0", include_in_schema=False)
@collector_router.post("/services/collector/raw", include_in_schema=False)
async def event_collector(
    request: Request, control: ServicesDep, authorization: Annotated[str, Header()] = ""
) -> JSONResponse:
    """The protocol of the Splunk HTTP Event Collector, which many products can speak. The token
    is the key of an HTTP source."""
    key = authorization.removeprefix("Splunk ").removeprefix("Bearer ").strip()
    try:
        services = await run_in_threadpool(control.platform.for_key, key)
        source = await run_in_threadpool(services.pipeline.source_for_key, key)
        body = await _read_body(request, services.settings.max_log_body_bytes)
        raw = request.url.path.endswith("/raw")
        records = split_body(body) if raw else _hec_records(body)
        await run_in_threadpool(_store, services, source, records, None)
    except AuthenticationError:
        return JSONResponse({"text": "Invalid token", "code": 4}, 403)
    except RateLimitedError:
        return JSONResponse({"text": "Server is busy", "code": 9}, 503)
    except BadRequestError as exc:
        return JSONResponse({"text": exc.message, "code": 6}, 400)
    return JSONResponse({"text": "Success", "code": 0})


@collector_router.get("/services/collector/health", include_in_schema=False)
def event_collector_health() -> dict[str, Any]:
    return {"text": "HEC is healthy", "code": 17}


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
    context: Annotated[Context, Depends(require("exports:read"))], query: LogQuery,
    approval: UUID | None = None,
) -> StreamingResponse:  # fmt: skip
    """Large exports, and those of some sources, need the approval of a second person. The file then
    names who got it, in every line."""
    services, limit = context.services, context.services.settings.export_max_rows
    count, sources = services.logs.extent(query)
    mark = ""
    if services.exports.needs_approval(min(count, limit), sources):
        if approval is None:
            raise ApprovalNeededError(f"An export of {min(count, limit):,} events needs the approval of a "
                                      "second person. Ask for it first.")  # fmt: skip
        mark = services.exports.use(approval, query.query, query.range.start, query.range.end,
                                    context.user)  # fmt: skip
    columns, rows = services.logs.export(query, limit)
    context.audit("export.logs", max_rows=limit, records=count, watermark=mark,
                  query=query.model_dump(mode="json"))  # fmt: skip
    if mark:
        columns, rows = [*columns, "exported_for"], ([*row, mark] for row in rows)
    return csv_response("security-events.csv", columns, rows)


class ExportRequest(BaseModel):
    query: LogQuery
    reason: str = Field(min_length=10, max_length=1000)


@router.post("/export/requests", status_code=201)
def ask_for_export(
    context: Annotated[Context, Depends(require("exports:read"))], data: ExportRequest
) -> dict[str, Any]:
    count, _ = context.services.logs.extent(data.query)
    made = context.services.exports.ask(
        data.query.query, data.query.range.start, data.query.range.end, count, data.reason,
        context.user)  # fmt: skip
    context.audit("export.ask", resource=str(made), records=count)
    return {"id": made, "records": count}


@router.get("/export/requests")
def own_export_requests(
    context: Annotated[Context, Depends(require("exports:read"))],
) -> list[dict[str, Any]]:
    """What this person asked for, and whether somebody agreed."""
    return [r for r in context.services.exports.all() if r["requested_by"] == context.user.email][
        :20
    ]


@router.get("/fields")
def fields(context: Reader) -> list[dict[str, Any]]:
    return [
        {"name": name, "type": f.type, "description": f.description, "groupable": f.groupable}
        for name, f in FIELDS.items()
    ]


@router.get("/{event_id}/alerts")
def alerts_of_event(
    context: Annotated[Context, Depends(require("alerts:read"))], event_id: UUID,
    timestamp: datetime | None = None,
) -> list[Alert]:  # fmt: skip
    """The alerts that this event is evidence for."""
    event = context.services.logs.get(event_id, timestamp)
    return trace.alerts_of_event(context.services.alerts, event)


@router.get("/{event_id}")
def get_event(context: Reader, event_id: UUID, timestamp: datetime | None = None) -> dict[str, Any]:
    event = context.services.logs.get(event_id, timestamp)
    context.audit("log.view", resource=str(event_id))
    return event
