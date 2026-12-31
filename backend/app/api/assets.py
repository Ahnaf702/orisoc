from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.api.deps import Context, require
from app.core.errors import PayloadTooLargeError
from app.siem.assets import (
    Asset,
    AssetInput,
    AssetPage,
    GroupFilter,
    ImportReport,
    Software,
)

router = APIRouter(prefix="/assets", tags=["assets"])
Reader = Annotated[Context, Depends(require("assets:read"))]
Writer = Annotated[Context, Depends(require("assets:write"))]
MAX_BYTES = 20 * 1024 * 1024
GroupName = Annotated[str, Field(pattern=r"^[\w .-]{2,60}$")]


class Link(BaseModel):
    depends_on: UUID
    note: str = Field(default="", max_length=200)


class VulnerabilityStatus(BaseModel):
    status: Literal["open", "accepted", "fixed"]


async def _text(request: Request) -> str:
    parts, size = [], 0
    async for part in request.stream():
        size += len(part)
        if size > MAX_BYTES:
            raise PayloadTooLargeError("Import at most 20 MB at a time.")
        parts.append(part)
    return b"".join(parts).decode("utf-8", errors="replace")


@router.get("")
def list_assets(
    context: Reader,
    search: Annotated[str, Query(max_length=200)] = "",
    group: Annotated[str, Query(max_length=60)] = "",
    kind: Annotated[str, Query(max_length=20)] = "",
    environment: Literal["", "it", "ot"] = "",
    unconfirmed: bool = False,
    vulnerable: bool = False,
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> AssetPage:
    return context.services.assets.page(
        search=search, group=group, kind=kind, environment=environment, unconfirmed=unconfirmed,
        vulnerable=vulnerable, page=page, page_size=page_size,
    )  # fmt: skip


@router.get("/posture")
def posture(context: Reader) -> dict[str, Any]:
    return context.services.assets.posture()


@router.get("/groups")
def list_groups(context: Reader) -> list[dict[str, Any]]:
    return context.services.assets.groups()


@router.put("/groups/{name}")
def save_group(context: Writer, name: GroupName, data: GroupFilter) -> None:
    context.services.assets.save_group(name, data, context.user.email)
    context.audit("asset_group.save", resource=name, filter=data.model_dump())


@router.delete("/groups/{name}", status_code=204)
def delete_group(context: Writer, name: str) -> None:
    context.services.assets.delete_group(name)
    context.audit("asset_group.delete", resource=name)


@router.post("/import")
async def import_assets(
    context: Writer, request: Request,
    source: Annotated[str, Query(pattern=r"^[\w .-]{1,60}$")] = "import",
) -> ImportReport:  # fmt: skip
    """The body is CSV with a header line, or a JSON list, for example an export of a CMDB."""
    content = await _text(request)
    assets = context.services.assets
    report = await run_in_threadpool(assets.import_assets, content, source, context.user.email)
    context.audit("asset.import", resource=source, created=report.created, updated=report.updated,
                  errors=len(report.errors))  # fmt: skip
    return report


@router.get("/vulnerability-lists")
def vulnerability_lists(context: Reader) -> dict[str, Any]:
    """How fresh the public lists are, and how many open entries come from them."""
    return context.services.vulnerabilities.state()


@router.post("/vulnerability-lists/match")
def match_vulnerabilities(context: Writer) -> dict[str, int]:
    """Compares the installed versions with the lists now. It happens every hour by itself."""
    found = context.services.vulnerabilities.match()
    context.audit("asset.match_vulnerabilities", resource="software", result=found)
    return found


@router.post("/import-vulnerabilities")
async def import_vulnerabilities(
    context: Writer, request: Request,
    source: Annotated[str, Query(pattern=r"^[\w .-]{1,60}$")] = "scanner",
) -> ImportReport:  # fmt: skip
    """Columns: asset (name or address), cve, title, cvss, exploited."""
    content = await _text(request)
    report = await run_in_threadpool(
        context.services.assets.import_vulnerabilities, content, source, context.user.email
    )
    context.audit("asset.import_vulnerabilities", resource=source, created=report.created,
                  updated=report.updated, errors=len(report.errors))  # fmt: skip
    return report


@router.post("/discover")
def discover(context: Writer, hours: Annotated[int, Query(ge=1, le=168)] = 24) -> list[str]:
    found = context.services.assets.discover(hours)
    context.audit("asset.discover", found=len(found))
    return found


@router.post("", status_code=201)
def create_asset(context: Writer, data: AssetInput) -> Asset:
    asset = context.services.assets.create(data, context.user.email)
    context.audit("asset.create", resource=asset.name)
    return asset


@router.get("/{asset_id}")
def get_asset(context: Reader, asset_id: UUID) -> dict[str, Any]:
    return context.services.assets.detail(asset_id)


@router.put("/{asset_id}")
def update_asset(context: Writer, asset_id: UUID, data: AssetInput) -> Asset:
    asset = context.services.assets.update(asset_id, data, context.user.email)
    context.audit("asset.update", resource=asset.name)
    return asset


@router.delete("/{asset_id}", status_code=204)
def delete_asset(context: Writer, asset_id: UUID) -> None:
    context.audit("asset.delete", resource=context.services.assets.delete(asset_id))


@router.put("/{asset_id}/software")
def set_software(context: Writer, asset_id: UUID, items: list[Software]) -> int:
    count = context.services.assets.set_software(asset_id, items[:5000], context.user.email)
    context.audit("asset.software", resource=str(asset_id), count=count)
    return count


@router.patch("/{asset_id}/vulnerabilities/{cve}", status_code=204)
def set_vulnerability(context: Writer, asset_id: UUID, cve: str, data: VulnerabilityStatus) -> None:
    context.services.assets.set_vulnerability(asset_id, cve, data.status, context.user.email)
    context.audit("asset.vulnerability", resource=str(asset_id), cve=cve, status=data.status)


@router.post("/{asset_id}/dependencies", status_code=204)
def link(context: Writer, asset_id: UUID, data: Link) -> None:
    context.services.assets.link(asset_id, data.depends_on, data.note, context.user.email)
    context.audit("asset.link", resource=str(asset_id), depends_on=str(data.depends_on))


@router.delete("/{asset_id}/dependencies/{depends_on}", status_code=204)
def unlink(context: Writer, asset_id: UUID, depends_on: UUID) -> None:
    context.services.assets.unlink(asset_id, depends_on, context.user.email)
    context.audit("asset.unlink", resource=str(asset_id), depends_on=str(depends_on))
