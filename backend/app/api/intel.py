from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.core.errors import PayloadTooLargeError, UpstreamError
from app.siem.intel import (
    ImportResult,
    IndicatorInput,
    IndicatorPage,
    IntelError,
    IntelResult,
)

router = APIRouter(prefix="/intel", tags=["threat intelligence"])
Reader = Annotated[Context, Depends(require("intel:read"))]
Writer = Annotated[Context, Depends(require("intel:write"))]
MAX_FILE = 20 * 1024 * 1024


class LookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    value: str = Field(min_length=3, max_length=2000)
    refresh: bool = False


class LookupResponse(BaseModel):
    results: list[IntelResult]
    errors: list[str]


@router.get("/status")
def status(context: Reader) -> dict[str, Any]:
    intel = context.services.intel
    active = {p.name for p in intel.providers}
    last = intel.last_sync() if "opencti" in active else None
    return {
        "opencti": {"is_configured": "opencti" in active, "url": intel.settings.opencti_url,
                    "last_sync": last[0] if last else None,
                    "last_result": last[1] if last else None},
        "virustotal": {"is_configured": "virustotal" in active,
                       "requests_per_minute": intel.settings.virustotal_requests_per_minute,
                       "requests_per_day": intel.settings.virustotal_requests_per_day},
        "auto_enrich": intel.settings.intel_auto_enrich,
    }  # fmt: skip


@router.post("/lookup")
def lookup(context: Reader, request: LookupRequest) -> LookupResponse:
    """POST, so that the value does not end up in the logs of a proxy."""
    results, errors = context.services.intel.lookup(request.value, refresh=request.refresh)
    context.audit("intel.lookup", resource=request.value[:200], answers=len(results))
    return LookupResponse(results=results, errors=errors)


@router.get("/indicators")
def indicators(
    context: Reader,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    search: Annotated[str, Query(max_length=200)] = "",
    source: Annotated[str, Query(max_length=80)] = "",
) -> IndicatorPage:
    return context.services.intel.page(page=page, page_size=page_size, search=search, source=source)


@router.post("/indicators", status_code=201)
def add_indicators(
    context: Writer, items: Annotated[list[IndicatorInput], Field(min_length=1, max_length=1000)]
) -> ImportResult:
    result = context.services.intel.add(items)
    context.audit("intel.add", added=result.added, rejected=len(result.rejected))
    return result


@router.post("/indicators/import")
def import_indicators(
    context: Writer,
    file: Annotated[UploadFile, File()],
    source: Annotated[str, Form(min_length=1, max_length=80)] = "Local list",
) -> ImportResult:
    content = file.file.read(MAX_FILE + 1)
    if len(content) > MAX_FILE:
        raise PayloadTooLargeError("The file is larger than 20 MB.")
    result = context.services.intel.import_csv(content, source)
    context.audit(
        "intel.import", resource=source, added=result.added, rejected=len(result.rejected)
    )
    return result


@router.delete("/indicators")
def remove_indicator(
    context: Writer, value: Annotated[str, Query(max_length=2000)],
    source: Annotated[str, Query(max_length=80)],
) -> dict[str, int]:  # fmt: skip
    removed = context.services.intel.remove(value, source)
    context.audit("intel.remove", resource=value[:200], source=source)
    return {"removed": removed}


@router.post("/opencti/sync")
def sync_opencti(context: Writer) -> dict[str, int]:
    """Fetch new indicators now. The detector also does this on its own schedule."""
    try:
        count = context.services.intel.sync_opencti()
    except IntelError as exc:
        raise UpstreamError(str(exc)) from exc
    context.audit("intel.sync", resource="opencti", indicators=count)
    return {"indicators": count}
