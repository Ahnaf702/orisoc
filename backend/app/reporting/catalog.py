"""The templates of `reporting/`, own designs, and the words of the other language."""

from datetime import date
from functools import lru_cache
from typing import Annotated, Any, Literal, Self
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import NotFoundError
from app.core.postgres import Postgres
from app.reporting.datasets import DATASETS
from app.reporting.metrics import FOLDER, WORK, dictionary
from app.services.store import Store

Language = Literal["en", "bn"]
Class = Literal["internal", "confidential", "restricted"]
Cadence = Literal[
    "live",
    "shift",
    "daily",
    "weekly",
    "monthly",
    "quarterly",
    "annual",
    "incident",
    "threshold",
    "audit",
    "ad_hoc",
]
Title = Annotated[str, Field(min_length=2, max_length=160)]


class Part(BaseModel):
    """One part of a report: words, figures or a table."""

    model_config = ConfigDict(extra="forbid")
    kind: Literal["text", "metrics", "table", "chart", "page"]
    title: str = Field(default="", max_length=160)
    title_bn: str = Field(default="", max_length=160)
    text: str = Field(default="", max_length=10_000)  # never HTML: every format writes it as it is
    metrics: list[str] = Field(default_factory=list, max_length=20)
    dataset: str = ""
    columns: list[str] = Field(default_factory=list, max_length=20)  # empty: all
    rows: int = Field(default=200, ge=1, le=5000)
    compare: bool = False

    @model_validator(mode="after")
    def _known(self) -> Self:
        if self.kind in ("table", "chart"):
            if self.dataset not in DATASETS:
                raise ValueError(f"There is no dataset named {self.dataset or 'nothing'}.")
            if wrong := [c for c in self.columns if c not in DATASETS[self.dataset].columns]:
                raise ValueError(f"The dataset {self.dataset} has no column {wrong[0]}.")
        if self.kind == "metrics" and (
            not self.metrics or any(m not in WORK for m in self.metrics)
        ):
            raise ValueError("Choose metrics of the dictionary.")
        if self.kind == "text" and not self.text.strip():
            raise ValueError("Write the text of this part.")
        return self


class Brand(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="", max_length=120)  # of the organization, on every page
    color: str = Field(default="#0369a1", pattern=r"^#[0-9a-fA-F]{6}$")
    footer: str = Field(default="", max_length=200)

    @field_validator("color")
    @classmethod
    def _dark(cls, value: str) -> str:
        """White text stands on it, so it has to be dark enough to read."""
        r, g, b = (int(value[i : i + 2], 16) / 255 for i in (1, 3, 5))
        light = sum(
            w * (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
            for w, c in zip((0.2126, 0.7152, 0.0722), (r, g, b), strict=True)
        )
        if 1.05 / (light + 0.05) < 4.5:
            raise ValueError("White text cannot be read on this color. Choose a darker one.")
        return value


class Design(BaseModel):
    """A report that somebody put together. Its versions are kept."""

    model_config = ConfigDict(extra="forbid")
    title_bn: str = Field(default="", max_length=160)
    about: str = Field(default="", max_length=1000)
    data_class: Class = "internal"
    parts: list[Part] = Field(min_length=1, max_length=60)
    brand: Brand = Brand()
    narrative: bool = False


class DesignInput(Design):
    name: Title
    version: int | None = None


class BusinessCalendar(BaseModel):
    """When reports are due. Days that are off move a report to the next working day."""

    model_config = ConfigDict(extra="forbid")
    timezone: str = "UTC"
    days: list[int] = Field(
        default=[0, 1, 2, 3, 4, 5, 6], min_length=1, max_length=7
    )  # Monday is 0
    holidays: list[date] = Field(default_factory=list, max_length=400)
    shifts: list[int] = Field(
        default=[0, 8, 16], min_length=1, max_length=6
    )  # the hours in which shifts begin
    week_starts: int = Field(default=0, ge=0, le=6)

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"There is no time zone named {value}.") from exc
        return value

    @field_validator("shifts")
    @classmethod
    def _hours(cls, value: list[int]) -> list[int]:
        if any(not 0 <= h <= 23 for h in value):
            raise ValueError("A shift begins in an hour from 0 to 23.")
        return sorted(set(value))


@lru_cache
def _file() -> dict[str, Any]:
    found: dict[str, Any] = yaml.safe_load((FOLDER / "templates.yml").read_text())
    return found


@lru_cache
def values() -> tuple[str, ...]:
    return tuple(yaml.safe_load((FOLDER / "words.bn.yml").read_text())["values"])


@lru_cache
def words() -> dict[str, str]:
    """English to Bengali, for everything that a report prints by itself."""
    raw = yaml.safe_load((FOLDER / "words.bn.yml").read_text())
    found: dict[str, str] = dict(raw["words"]) | raw["values"]
    for line in raw["columns"].splitlines():
        for pair in line.split(";"):
            if "=" in pair:
                name, _, other = pair.partition("=")
                found[name.strip()] = other.strip()
    found |= {DATASETS[k].title: v for k, v in raw["datasets"].items()}
    found |= {dictionary()[k].title: v for k, v in raw["metrics"].items()}
    for audience in _file()["audiences"]:
        found[audience["title"]] = audience["bn"]
        found |= {o["title"]: o["bn"] for o in audience["outputs"].values()}
    return found


class Template(BaseModel):
    id: str  # an audience, an output, or "own:<id>"
    title: str
    title_bn: str
    audience: str
    audience_title: str
    data_class: Class
    every: list[str]
    parts: list[Part]
    brand: Brand = Brand()
    version: str
    is_pack: bool = False
    is_own: bool = False
    narrative: bool = False
    needs: list[str] = []
    needs_case: bool = False
    outputs: list[str] = []


def _parts(output: dict[str, Any], *, heading: bool) -> list[Part]:
    parts = []
    if output.get("m"):
        parts.append(
            Part(
                kind="metrics",
                title=output["title"],
                title_bn=output["bn"],
                metrics=output["m"],
                compare=output.get("compare", False),
            )
        )
    for name in output.get("d", []):
        same = heading and not parts
        parts.append(
            Part(
                kind="table",
                dataset=name,
                title=output["title"] if same else "",
                title_bn=output["bn"] if same else "",
            )
        )
        if DATASETS[name].chart:
            parts.insert(-1, Part(kind="chart", dataset=name, rows=40))
    if output.get("note"):
        parts.append(Part(kind="text", text=output["note"]))
    return parts


def _needs(parts: list[Part]) -> list[str]:
    found = {n for p in parts if p.dataset for n in DATASETS[p.dataset].needs}
    return sorted(found | {n for p in parts for m in p.metrics for n in WORK[m][0]})


@lru_cache
def templates() -> dict[str, Template]:
    """The pack of each audience, and every output of it alone."""
    found: dict[str, Template] = {}
    version = str(_file()["version"])
    for a in _file()["audiences"]:
        data_class = a.get("class", "internal")
        common = {
            "audience": a["id"],
            "audience_title": a["title"],
            "data_class": data_class,
            "every": a["every"],
            "version": version,
        }
        every: list[Part] = []
        seen: set[str] = set()
        for name, output in a["outputs"].items():
            parts = _parts(output, heading=True)
            found[name] = Template(id=name, title=output["title"], title_bn=output["bn"], parts=parts, narrative=output.get("narrative", False),
                                   needs=_needs(parts), needs_case=any(DATASETS[p.dataset].is_for_case for p in parts if p.dataset), **common)  # fmt: skip
            # In the pack a table stands once, although two outputs use it.
            every += [p for p in parts if not (p.dataset and f"{p.kind}:{p.dataset}" in seen)]
            seen |= {f"{p.kind}:{p.dataset}" for p in parts if p.dataset}
        found[a["id"]] = Template(id=a["id"], title=a["title"], title_bn=a["bn"], parts=every, is_pack=True, narrative=True, needs=_needs(every),
                                  needs_case=any(DATASETS[p.dataset].is_for_case for p in every if p.dataset), outputs=list(a["outputs"]), **common)  # fmt: skip
    return found


class Designs:
    def __init__(self, pg: Postgres) -> None:
        self.store = Store(pg, "report_design", Design, "report design")
        self.calendars = Store(pg, "report_calendar", BusinessCalendar, "calendar")

    def calendar(self) -> BusinessCalendar:
        found = self.calendars.named("calendar")
        return found.data if found else BusinessCalendar()

    def save_calendar(self, data: BusinessCalendar, actor: str) -> BusinessCalendar:
        before = self.calendars.named("calendar")
        if before:
            return self.calendars.update(before.id, "calendar", data, actor).data
        return self.calendars.create("calendar", data, actor).data

    def own(self) -> list[Template]:
        return [self._template(r) for r in self.store.all()]

    @staticmethod
    def _template(record: Any) -> Template:
        d: Design = record.data
        return Template(id=f"own:{record.id}", title=record.name, title_bn=d.title_bn, audience="own", audience_title="Own reports", data_class=d.data_class, every=["ad_hoc"],
                        parts=d.parts, brand=d.brand, version=str(record.version), is_own=True, narrative=d.narrative, needs=_needs(d.parts),
                        needs_case=any(DATASETS[p.dataset].is_for_case for p in d.parts if p.dataset))  # fmt: skip

    def find(self, name: str) -> Template:
        if name.startswith("own:"):
            try:
                return self._template(self.store.get(UUID(name[4:])))
            except ValueError as exc:
                raise NotFoundError("This report design does not exist.") from exc
        found = templates().get(name)
        if found is None:
            raise NotFoundError(f"There is no report named {name}.")
        return found
