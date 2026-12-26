"""The catalog of integrations, their health, and the credentials that inputs use."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query
from pydantic import BaseModel, ConfigDict

from app.api.deps import Context, require
from app.core.errors import NotFoundError
from app.services.credentials import Credential, CredentialInput
from app.siem import catalog
from app.siem.inputs import INPUTS, LogEntry
from app.siem.inputs.service import InputData
from app.siem.integrations import Instance, IntegrationService
from app.siem.parsers import REGISTRY
from app.siem.profiles import PROFILES

router = APIRouter(tags=["integrations"])
Reader = Annotated[Context, Depends(require("sources:read"))]
Writer = Annotated[Context, Depends(require("sources:write"))]
CredentialName = Annotated[str, Path(max_length=100)]


def _service(context: Context) -> IntegrationService:
    s = context.services
    return IntegrationService(s.db, s.pg, s.sources)


@router.get("/integrations")
def list_integrations(context: Reader) -> list[Instance]:
    """Every configured log source and input, with its state and numbers."""
    return _service(context).instances()


@router.get("/integrations/overview")
def overview(context: Reader) -> dict[str, Any]:
    return _service(context).overview()


@router.get("/integrations/problems")
def problems(
    context: Reader, subject: Annotated[str, Query(max_length=80)] = "",
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> list[LogEntry]:  # fmt: skip
    """What went wrong while collecting. The same problem within an hour is one entry."""
    return _service(context).inputs.problems(subject, limit)


@router.get("/integrations/catalog")
def list_catalog(
    context: Reader,
    search: Annotated[str, Query(max_length=100)] = "",
    category: Annotated[str, Query(max_length=40)] = "",
    way: Annotated[str, Query(max_length=40)] = "",
    status: Annotated[str, Query(max_length=40)] = "",
    support: Annotated[str, Query(max_length=40)] = "",
    data_format: Annotated[str, Query(alias="format", max_length=40)] = "",
) -> dict[str, Any]:
    words = search.lower().split()
    found = [
        e for e in catalog.load()
        if all(w in f"{e.vendor} {e.product} {e.format} {e.note}".lower() for w in words)
        and (not category or e.category == category)
        and (not way or way in e.via)
        and (not status or e.status == status)
        and (not support or e.support == support)
        and (not data_format or data_format.lower() in e.format.lower())
    ]  # fmt: skip
    return {
        "entries": found, "numbers": catalog.numbers(), "categories": catalog.CATEGORIES,
        "ways": catalog.WAYS, "statuses": catalog.STATUS,
    }  # fmt: skip


class NormalizerInfo(BaseModel):
    name: str
    title: str
    kind: str  # built-in or profile
    version: int
    vendor: str
    product: str
    covers: str = ""
    verified: str = ""
    samples: list[Any] = []


def _normalizer(name: str) -> NormalizerInfo:
    if parser := PROFILES.get(name):
        p = parser.profile
        return NormalizerInfo(name=p.id, title=p.title, kind="profile", version=p.version,
                              vendor=p.vendor, product=p.product, covers=p.covers,
                              verified=p.verified, samples=[s.line for s in p.samples])  # fmt: skip
    built_in = REGISTRY[name]
    return NormalizerInfo(
        name=name, title=built_in.title, kind="built-in", version=built_in.version,
        vendor=built_in.vendor, product=built_in.product, samples=[built_in.sample],
    )  # fmt: skip


@router.get("/integrations/normalizers")
def normalizers(context: Reader) -> list[NormalizerInfo]:
    """Every normalizer with its version and sample lines."""
    names = [*REGISTRY, *PROFILES]
    return sorted((_normalizer(n) for n in names), key=lambda n: n.title.lower())


@router.get("/integrations/catalog/{entry_id}")
def catalog_entry(context: Reader, entry_id: Annotated[str, Path(max_length=80)]) -> dict[str, Any]:
    """An entry with everything that is needed to connect it."""
    entry = catalog.find(entry_id)
    preset = catalog.presets().get(entry.preset)
    return {
        "entry": entry,
        "status": catalog.STATUS[entry.status],
        "ways": [
            {"way": w, "title": catalog.WAYS[w], "input": catalog.INPUT_OF.get(w, "")}
            for w in entry.via
        ],
        "normalizers": [_normalizer(n) for n in entry.normalizers],
        "preset": preset.model_dump(exclude={"sample"}) if preset else None,
        "configured": [i for i in _service(context).instances() if i.integration == entry.id],
    }


class PresetAnswers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    answers: dict[str, str] = {}
    credential: str = ""


@router.post("/integrations/presets/{preset_id}/settings")
def preset_settings(context: Reader, preset_id: str, data: PresetAnswers) -> dict[str, Any]:
    """The settings of an input for these answers. Nothing is stored or contacted."""
    preset = catalog.presets().get(preset_id)
    if preset is None:
        raise NotFoundError("There is no such preset.")
    settings = catalog.fill(preset, data.answers)
    if data.credential:
        field = "password_file" if "password_file" in INPUTS[preset.kind].Settings.model_fields \
            else "auth_file"  # fmt: skip
        settings[field] = data.credential
    checked = _service(context).inputs.checked(
        InputData(name="preset", kind=preset.kind, settings=settings)
    )
    return {"kind": preset.kind, "settings": checked}


# --- credentials -----------------------------------------------------------------------------


@router.get("/credentials")
def list_credentials(context: Reader) -> list[Credential]:
    """Names and users of the credentials. No API returns a value."""
    return context.services.credentials.all()


@router.put("/credentials/{name}")
def save_credential(context: Writer, name: CredentialName, data: CredentialInput) -> Credential:
    saved = context.services.credentials.save(name, data, context.user.email)
    context.audit("credential.save", resource=name)
    return saved


@router.delete("/credentials/{name}", status_code=204)
def delete_credential(context: Writer, name: CredentialName) -> None:
    context.services.credentials.delete(name)
    context.audit("credential.delete", resource=name)
