from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import Context, require
from app.core.errors import BadRequestError
from app.siem.custom import NAME, TARGETS, CustomParser, CustomParserDefinition
from app.siem.parsers import REGISTRY
from app.siem.pipeline import Incoming, Pipeline, Source, split_body
from app.siem.schema import COLUMNS
from app.siem.sources import (
    CustomParserInput,
    CustomParserRecord,
    LogSource,
    NewLogSource,
    SourceInput,
    UnassignedSender,
)

router = APIRouter(tags=["log sources"])
Reader = Annotated[Context, Depends(require("sources:read"))]
Writer = Annotated[Context, Depends(require("sources:write"))]


@router.get("/sources")
def list_sources(context: Reader) -> list[LogSource]:
    return context.services.sources.all()


@router.get("/sources/unassigned")
def unassigned(context: Reader) -> list[UnassignedSender]:
    return context.services.sources.unassigned()


@router.post("/sources", status_code=201)
def create_source(context: Writer, data: SourceInput) -> NewLogSource:
    """The key of an HTTP source is in this answer only. It is stored as a hash."""
    created = context.services.sources.create(data, context.user.email)
    context.services.pipeline.changed()
    context.audit("source.create", resource=data.name, settings=data.model_dump())
    return created


@router.put("/sources/{source_id}")
def update_source(
    context: Writer, source_id: UUID, data: SourceInput, apply_retention_to_existing: bool = False
) -> LogSource:
    source = context.services.sources.update(source_id, data, context.user.email)
    if apply_retention_to_existing:
        context.services.sources.apply_retention(source)
    context.services.pipeline.changed()
    context.audit("source.update", resource=data.name, settings=data.model_dump(),
                  applied_to_existing=apply_retention_to_existing)  # fmt: skip
    return source


@router.post("/sources/{source_id}/key")
def rotate_key(context: Writer, source_id: UUID) -> NewLogSource:
    """A new key. The old one stops working within seconds."""
    created = context.services.sources.rotate_key(source_id, context.user.email)
    context.services.pipeline.changed()
    context.audit("source.rotate_key", resource=created.source.name)
    return created


@router.delete("/sources/{source_id}", status_code=204)
def delete_source(context: Writer, source_id: UUID) -> None:
    """Stored events stay until their retention period ends."""
    name = context.services.sources.delete(source_id, context.user.email)
    context.services.pipeline.changed()
    context.audit("source.delete", resource=name)


class ParserInfo(BaseModel):
    name: str
    title: str
    is_builtin: bool
    version: int = 1
    sample: str = ""


@router.get("/parsers")
def list_parsers(context: Reader) -> list[ParserInfo]:
    built_in = [
        ParserInfo(name=p.name, title=p.title, is_builtin=True, version=p.version, sample=p.sample)
        for p in REGISTRY.values()
    ]
    custom = [
        ParserInfo(name=p.name, title=p.description or p.name, is_builtin=False)
        for p in context.services.sources.custom_parsers()
    ]
    return sorted(built_in, key=lambda p: p.title.lower()) + custom


@router.get("/parsers/custom")
def list_custom(context: Reader) -> list[CustomParserRecord]:
    return context.services.sources.custom_parsers()


@router.get("/parsers/fields")
def parser_fields(context: Reader) -> list[str]:
    return TARGETS


class NewCustomParser(CustomParserInput):
    name: str = Field(pattern=NAME)


@router.post("/parsers/custom", status_code=201)
def create_custom(context: Writer, data: NewCustomParser) -> CustomParserRecord:
    fields = CustomParserInput(description=data.description, definition=data.definition)
    saved = context.services.sources.save_parser(data.name, fields, context.user.email, create=True)
    context.services.pipeline.changed()
    context.audit("parser.create", resource=data.name, definition=data.definition.model_dump())
    return saved


@router.put("/parsers/custom/{name}")
def update_custom(context: Writer, name: str, data: CustomParserInput) -> CustomParserRecord:
    saved = context.services.sources.save_parser(name, data, context.user.email, create=False)
    context.services.pipeline.changed()
    context.audit("parser.update", resource=name, definition=data.definition.model_dump())
    return saved


@router.delete("/parsers/custom/{name}", status_code=204)
def delete_custom(context: Writer, name: str) -> None:
    context.services.sources.delete_parser(name, context.user.email)
    context.services.pipeline.changed()
    context.audit("parser.delete", resource=name)


class ParserTest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=65_536)
    parser: str = Field(default="auto", max_length=60)
    definition: CustomParserDefinition | None = None
    timezone: str = Field(default="UTC", max_length=60)


@router.post("/parsers/test")
def try_parser(context: Reader, test: ParserTest) -> list[dict[str, Any]]:
    """Parse sample lines without storing them. Pass a definition to try one before saving."""
    pipeline = Pipeline("test")
    context.services.pipeline.refresh()
    pipeline.custom = dict(context.services.pipeline.pipeline.custom)
    pipeline.indicators = context.services.pipeline.pipeline.indicators
    parser = test.parser
    if test.definition:
        parser = "test_parser"
        pipeline.custom[parser] = CustomParser(parser, test.definition)
    elif parser != "auto" and parser not in REGISTRY and parser not in pipeline.custom:
        raise BadRequestError(f"There is no parser named {parser}.")
    source = Source("Test", parser, test.timezone)
    now = datetime.now(UTC)
    items = [Incoming(r, now, source=source) for r in split_body(test.text.encode())[:20]]
    batch = pipeline.process(items, UUID(int=0))
    hidden = {"event_id", "received_at", "collector", "source_name", "retention_days"}
    return [
        {k: v for k, v in zip(COLUMNS, row, strict=True)
         if k not in hidden and v not in ("", 0, {}, None)}
        for row in batch.rows
    ]  # fmt: skip
