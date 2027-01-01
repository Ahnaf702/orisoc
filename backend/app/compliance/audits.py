"""Audits: the plan of a year, one audit with its team and papers, samples that anybody can draw again,
requests for evidence, and the way to a closed audit.

OriSOC keeps the work and draws the samples. The conclusion belongs to the auditor. Who prepares a paper
does not review it, and who owns what is audited is not on the team.
"""

import hashlib
import json
import math
import zlib
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.compliance.findings import FindingService
from app.compliance.obligations import ObligationService
from app.compliance.packs import programs
from app.compliance.populations import POPULATIONS, describe, read
from app.core.clickhouse import Database
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Record, Store
from app.siem.assurance import draw

Kind = Literal["internal", "supplier", "external", "regulatory", "contractual", "readiness", "certification", "surveillance",
               "follow_up", "investigation", "continuous"]  # fmt: skip
Method = Literal["full", "random", "systematic", "stratified", "risk", "judgment"]
PaperKind = Literal[
    "interview",
    "walkthrough",
    "observation",
    "inspection",
    "recalculation",
    "reperformance",
    "analysis",
    "note",
]
MAX_SAMPLE = 2000
AUDIT_LOG_DAYS = 365
Email = Annotated[str, Field(min_length=3, max_length=254)]


class PlanItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=200)
    programs: list[str] = Field(min_length=1, max_length=20)
    month: int = Field(ge=1, le=12)
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    last_audit: date | None = None
    why: str = Field(default="", max_length=1000)


class Plan(BaseModel):
    """What is audited in a year, from the largest risk on."""

    model_config = ConfigDict(extra="forbid")
    year: int = Field(ge=2020, le=2100)
    items: list[PlanItem] = Field(min_length=1, max_length=100)
    approved_by: str = ""


class Declaration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    person: Email
    is_independent: bool
    text: str = Field(default="", max_length=1000)
    declared_at: datetime | None = None


class Audit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    form: Literal["point", "period"] = "period"  # the design on a day, or how it worked over a time
    mandate: str = Field(min_length=10, max_length=4000)
    scope: str = Field(min_length=10, max_length=4000)
    exclusions: str = Field(default="", max_length=4000)
    programs: list[str] = Field(min_length=1, max_length=20)
    start: datetime
    end: datetime
    materiality: str = Field(default="", max_length=2000)
    lead: Email
    team: list[Email] = Field(default_factory=list, max_length=50)
    reviewer: Email
    auditees: list[Email] = Field(default_factory=list, max_length=100)
    milestones: dict[str, date] = Field(default_factory=dict, max_length=20)
    declarations: list[Declaration] = Field(default_factory=list, max_length=60)
    obligations: list[dict[str, Any]] = Field(
        default_factory=list
    )  # with their versions, when fieldwork began
    follow_up_of: UUID | None = None
    conclusion: str = Field(default="", max_length=10_000)

    @model_validator(mode="after")
    def _whole(self) -> "Audit":
        if self.end < self.start or (self.form == "period" and self.end == self.start):
            raise ValueError("the period ends before it begins")
        if set(self.programs) - set(programs()):
            raise ValueError("there is no such audit program")
        people = {self.lead, *self.team, self.reviewer}
        if people & set(self.auditees):
            raise ValueError("somebody who is audited cannot be on the team")
        if self.reviewer in {self.lead, *self.team}:
            raise ValueError("the reviewer cannot be on the team")
        return self

    def people(self) -> set[str]:
        return {self.lead, *self.team, self.reviewer}


class Paper(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audit_id: UUID
    kind: PaperKind = "note"
    program: str = Field(default="", max_length=60)
    procedure: str = Field(default="", max_length=4000)
    text: str = Field(default="", max_length=100_000)
    evidence: list[dict[str, str]] = Field(default_factory=list, max_length=200)
    controls: list[str] = Field(default_factory=list, max_length=50)
    conclusion: Literal["", "in_order", "exception", "not_possible"] = ""
    comments: list[dict[str, str]] = Field(default_factory=list, max_length=500)
    prepared_by: str = ""
    reviewed_by: str = ""


class SampleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=200)
    population: str = Field(max_length=60)
    method: Method
    size: int = Field(default=25, ge=1, le=MAX_SAMPLE)
    rationale: str = Field(min_length=10, max_length=2000)
    limits: str = Field(default="", max_length=2000)
    chosen: list[str] = Field(default_factory=list, max_length=MAX_SAMPLE)  # for a judgment


class ItemResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=400)
    result: Literal["ok", "exception"]
    note: str = Field(default="", max_length=2000)


class Replacement(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=400)
    why: str = Field(min_length=10, max_length=1000)


class RequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=300)
    details: str = Field(default="", max_length=4000)
    asked_of: Email
    due_at: datetime | None = None


def choose(
    items: list[dict[str, Any]], method: Method, size: int, seed: str, chosen: list[str]
) -> list[dict[str, Any]]:
    """The same items, method and seed give the same sample, here and on any other computer."""
    size = min(size, len(items))
    if method == "full":
        if len(items) > MAX_SAMPLE:
            raise BadRequestError(f"Everything is only possible for up to {MAX_SAMPLE:,} items.")
        return list(items)
    if method == "judgment":
        known = {i["id"]: i for i in items}
        if not chosen or set(chosen) - set(known):
            raise BadRequestError("Choose items of this population.")
        return [known[i] for i in dict.fromkeys(chosen)]
    if method == "random" or not items:
        return draw(items, seed, size)
    if method == "systematic":
        ordered = sorted(items, key=lambda i: (str(i["at"]), i["id"]))
        step = len(ordered) / size
        begin = (int(seed[:8], 16) % 10_000) / 10_000 * step
        return [ordered[int(begin + n * step)] for n in range(size)]
    if method == "stratified":
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in items:
            groups[item["stratum"]].append(item)
        size = max(size, len(groups))
        shares = {g: max(1, math.floor(size * len(v) / len(items))) for g, v in groups.items()}
        rest = sorted(groups, key=lambda g: (-(size * len(groups[g]) / len(items) % 1), g))
        for g in rest:
            if sum(shares.values()) < size and shares[g] < len(groups[g]):
                shares[g] += 1
        return [i for g in sorted(groups) for i in draw(groups[g], seed, shares[g])]

    def priority(
        item: dict[str, Any],
    ) -> float:  # a weight of 8 comes about eight times as often as 1
        part = int(hashlib.sha256(f"{seed}:{item['id']}".encode()).hexdigest()[:13], 16) / 16**13
        return float((part or 1e-12) ** (1 / max(1, item["risk"])))

    return sorted(items, key=priority, reverse=True)[:size]


class AuditService:
    def __init__(self, pg: Postgres, db: Database, obligations: ObligationService, findings: FindingService,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:  # fmt: skip
        self.pg, self.db, self.obligations, self.findings, self._clock = (
            pg,
            db,
            obligations,
            findings,
            clock,
        )
        self.plans = Store(pg, "audit_plan", Plan, "plan")
        self.audits = Store(pg, "audit", Audit, "audit")
        self.papers = Store(pg, "workpaper", Paper, "paper")

    # --- plan -----------------------------------------------------------------------------------------

    def plan(self, year: int) -> dict[str, Any] | None:
        found = self.plans.named(str(year))
        if found is None:
            return None
        ranked = sorted(found.data.items, key=lambda i: (-i.likelihood * i.impact, i.month))
        return {
            "record": found,
            "items": [{**i.model_dump(), "risk": i.likelihood * i.impact} for i in ranked],
        }

    def save_plan(self, data: Plan, actor: str, version: int = 0) -> Record[Plan]:
        for item in data.items:
            if set(item.programs) - set(programs()):
                raise BadRequestError(f"{item.title}: there is no such audit program.")
        clean, found = data.model_copy(update={"approved_by": ""}), self.plans.named(str(data.year))
        if found:
            return self.plans.update(
                found.id, str(data.year), clean, actor, version, status="draft"
            )
        return self.plans.create(str(data.year), clean, actor, status="draft")

    def approve_plan(self, year: int, actor: str) -> Record[Plan]:
        found = self.plans.named(str(year))
        if found is None or found.status != "draft":
            raise ConflictError("There is no plan that waits.")
        if found.updated_by == actor:
            raise ForbiddenError("Somebody else has to approve the plan.")
        return self.plans.update(found.id, found.name, found.data.model_copy(update={"approved_by": actor}), actor, status="active",
                                 change="approved")  # fmt: skip

    # --- audits ---------------------------------------------------------------------------------------

    def create(self, name: str, data: Audit, actor: str) -> Record[Audit]:
        clean = data.model_copy(update={"declarations": [], "obligations": [], "conclusion": ""})
        return self.audits.create(name, clean, actor, status="planned")

    def update(
        self, audit_id: UUID, name: str, data: Audit, actor: str, version: int
    ) -> Record[Audit]:
        now = self.audits.get(audit_id)
        if now.status != "planned":
            raise ConflictError(
                "The scope is fixed once the fieldwork began. Close this audit and plan another one."
            )
        kept = [d for d in now.data.declarations if d.person in data.people()]
        clean = data.model_copy(update={"declarations": kept, "obligations": [], "conclusion": ""})
        return self.audits.update(audit_id, name, clean, actor, version)

    def declare(self, audit_id: UUID, data: Declaration, actor: str) -> Record[Audit]:
        """Everybody on the team says for themselves whether they are independent."""
        now = self.audits.get(audit_id)
        if actor not in now.data.people():
            raise ForbiddenError("You are not on the team of this audit.")
        others = [d for d in now.data.declarations if d.person != actor]
        own = data.model_copy(update={"person": actor, "declared_at": self._clock()})
        return self.audits.update(
            audit_id,
            now.name,
            now.data.model_copy(update={"declarations": [*others, own]}),
            actor,
            change="declared",
        )

    def begin(self, audit_id: UUID, actor: str) -> Record[Audit]:
        """Fixes the versions of the obligations, and makes a paper for every step of the programs."""
        now = self.audits.get(audit_id)
        if now.status != "planned":
            raise ConflictError("The fieldwork began already.")
        said = {d.person for d in now.data.declarations if d.is_independent}
        if missing := sorted({now.data.lead, *now.data.team, now.data.reviewer} - said):
            raise ConflictError(f"{missing[0]} did not declare to be independent.")
        versions = [{"id": str(r.id), "version": r.version, "name": r.data.content.name, "edition": r.data.content.edition, "sha": r.data.sha}
                    for r in self.obligations.valid()]  # fmt: skip
        begun = self.audits.update(audit_id, now.name, now.data.model_copy(update={"obligations": versions}), actor, status="fieldwork",
                                   change="begun")  # fmt: skip
        for program in now.data.programs:
            for number, step in enumerate(programs()[program].steps, 1):
                self.papers.create(f"{now.name[:50]} {program}-{number:02} {step.title}"[:120], Paper(
                    audit_id=audit_id, kind="inspection", program=program, procedure=step.procedure, controls=step.controls),
                    actor, status="open")  # fmt: skip
        return begun

    def finish(self, audit_id: UUID, conclusion: str, actor: str) -> Record[Audit]:
        now = self.audits.get(audit_id)
        if now.status != "fieldwork":
            raise ConflictError("This audit is not in the fieldwork.")
        if actor != now.data.lead:
            raise ForbiddenError("The lead of the audit writes the conclusion.")
        open_ = [p.name for p in self.papers_of(audit_id) if p.status != "reviewed"]
        if open_:
            raise ConflictError(f"{len(open_)} papers were not reviewed, such as: {open_[0]}")
        if left := [s["title"] for s in self.samples(audit_id) if s["status"] != "reviewed"]:
            raise ConflictError(f"{len(left)} samples were not reviewed, such as: {left[0]}")
        return self.audits.update(audit_id, now.name, now.data.model_copy(update={"conclusion": conclusion}), actor, status="review",
                                  change="concluded")  # fmt: skip

    def close(self, audit_id: UUID, actor: str, *, accept: bool) -> Record[Audit]:
        now = self.audits.get(audit_id)
        if now.status != "review":
            raise ConflictError("There is no conclusion to look at.")
        if actor != now.data.reviewer:
            raise ForbiddenError("The reviewer of the audit has to close it.")
        return self.audits.update(audit_id, now.name, now.data, actor, status="closed" if accept else "fieldwork",
                                  change="closed" if accept else "returned")  # fmt: skip

    def may_see(self, audit: Record[Audit], person: str, *, sees_all: bool) -> bool:
        return sees_all or person in audit.data.people() | set(audit.data.auditees)

    # --- papers ---------------------------------------------------------------------------------------

    def papers_of(self, audit_id: UUID) -> list[Record[Paper]]:
        return [p for p in self.papers.all() if p.data.audit_id == audit_id]

    def _field(self, audit_id: UUID, actor: str) -> Record[Audit]:
        audit = self.audits.get(audit_id)
        if audit.status != "fieldwork":
            raise ConflictError("Papers and samples belong to the fieldwork of an audit.")
        if actor not in audit.data.people():
            raise ForbiddenError("You are not on the team of this audit.")
        return audit

    def save_paper(
        self, name: str, data: Paper, actor: str, paper_id: UUID | None = None, version: int = 0
    ) -> Record[Paper]:
        """A change takes the review back."""
        self._field(data.audit_id, actor)
        if paper_id is None:
            clean = data.model_copy(
                update={"prepared_by": actor, "reviewed_by": "", "comments": []}
            )
            return self.papers.create(
                name, clean, actor, status="ready" if data.conclusion else "open"
            )
        now = self.papers.get(paper_id)
        if now.data.audit_id != data.audit_id:
            raise BadRequestError("A paper stays in its audit.")
        clean = data.model_copy(
            update={"prepared_by": actor, "reviewed_by": "", "comments": now.data.comments}
        )
        return self.papers.update(
            paper_id, name, clean, actor, version, status="ready" if data.conclusion else "open"
        )

    def review_paper(
        self, paper_id: UUID, actor: str, *, accept: bool, comment: str, is_same: bool
    ) -> Record[Paper]:
        now = self.papers.get(paper_id)
        self._field(now.data.audit_id, actor)
        if now.status != "ready":
            raise ConflictError("This paper has no conclusion yet.")
        if is_same or now.data.prepared_by == actor:
            raise ForbiddenError("Somebody else of the team has to review your paper.")
        if not accept and len(comment.strip()) < 5:
            raise BadRequestError("Say what is missing.")
        said = (
            [*now.data.comments, {"by": actor, "at": self._clock().isoformat(), "text": comment}]
            if comment.strip()
            else now.data.comments
        )
        data = now.data.model_copy(
            update={"comments": said, "reviewed_by": actor if accept else ""}
        )
        return self.papers.update(paper_id, now.name, data, actor, status="reviewed" if accept else "open",
                                  change="reviewed" if accept else "returned")  # fmt: skip

    # --- samples --------------------------------------------------------------------------------------

    def look(
        self, name: str, start: datetime, end: datetime, *, restricted: bool
    ) -> dict[str, Any]:
        """A population before anybody draws from it: how much there is, from where, and what is missing."""
        items = read(self.pg, self.db, name, start, end, restricted=restricted)
        source = POPULATIONS[name]
        return {**describe(items), "title": source.title, "rules": source.includes, "about": source.about,
                "missing": self._missing(name, start, end), "items": items[:500]}  # fmt: skip

    def _missing(self, name: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        source, found = POPULATIONS[name], []
        if source.is_state:
            found.append(
                {
                    "what": "period",
                    "why": "This is the present state. What was removed before today is not in it.",
                }
            )
        if source.kind == "audit" or name in ("refused", "provider_visits"):
            oldest = self._clock() - timedelta(days=AUDIT_LOG_DAYS)
            if start < oldest:
                found.append(
                    {
                        "what": "period",
                        "why": f"The audit log begins at {oldest:%Y-%m-%d}. What is older is not here.",
                    }
                )
            for row in self.pg.all("SELECT number, from_ts, to_ts, gaps FROM audit_checkpoints WHERE jsonb_array_length(gaps) > 0 AND "
                                   "to_ts > %s AND from_ts < %s ORDER BY number LIMIT 200", [start, end]):  # fmt: skip
                count = sum(g["missing"] for g in row["gaps"])
                found.append(
                    {
                        "what": f"{row['from_ts']:%Y-%m-%d %H:%M} to {row['to_ts']:%H:%M} UTC",
                        "why": f"{count} records never arrived.",
                    }
                )
        if name in (
            "payment_changes",
            "log_sources",
            "maker_checker",
            "alerts_closed",
            "alerts_serious",
        ):
            for row in self.pg.all("SELECT source_name, since, resolved_at FROM source_problems WHERE kind = 'silent' AND since < %s AND "
                                   "coalesce(resolved_at, now()) > %s ORDER BY since LIMIT 200", [end, start]):  # fmt: skip
                until = f"{row['resolved_at']:%Y-%m-%d %H:%M}" if row["resolved_at"] else "now"
                found.append(
                    {
                        "what": row["source_name"],
                        "why": f"sent nothing from {row['since']:%Y-%m-%d %H:%M} until {until} UTC.",
                    }
                )
        return found

    def draw_sample(
        self, audit_id: UUID, data: SampleInput, actor: str, *, restricted: bool
    ) -> dict[str, Any]:
        audit = self._field(audit_id, actor)
        start, end = audit.data.start, audit.data.end
        if audit.data.form == "point":
            start = end - timedelta(days=1)
        if end > self._clock():
            raise BadRequestError("The period is not over yet, so its items are not complete.")
        items = read(self.pg, self.db, data.population, start, end, restricted=restricted)
        about = describe(items)
        # From the population itself, so that nobody can look for a seed that suits.
        seed = hashlib.sha256(
            f"{audit_id}:{data.population}:{about['sha256']}".encode()
        ).hexdigest()[:32]
        picked = choose(items, data.method, data.size, seed, data.chosen)
        frozen = zlib.compress(
            json.dumps([[i["id"], str(i["at"]), i["stratum"], i["risk"]] for i in items]).encode(),
            9,
        )
        row = self.pg.one(
            "INSERT INTO audit_samples (audit_id, title, population, from_ts, to_ts, cutoff, rules, counted, by_source, missing, "
            "population_sha, frozen, method, size, seed, rationale, limits, items, made_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, "
            "%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            [audit_id, data.title, data.population, start, end, self._clock(), POPULATIONS[data.population].includes, about["counted"],
             Jsonb(about["by_source"]), Jsonb(self._missing(data.population, start, end)), about["sha256"], frozen, data.method, len(picked), seed,
             data.rationale, data.limits, _json([{**i, "result": "", "note": ""} for i in picked]), actor])  # fmt: skip
        return self.sample((row or {})["id"])

    def samples(self, audit_id: UUID) -> list[dict[str, Any]]:
        return [
            _plain(r)
            for r in self.pg.all(
                "SELECT * FROM audit_samples WHERE audit_id = %s ORDER BY made_at", [audit_id]
            )
        ]

    def sample(self, sample_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT * FROM audit_samples WHERE id = %s", [sample_id])
        if row is None:
            raise NotFoundError("This sample does not exist.")
        return _plain(row)

    def repeat(self, sample_id: UUID, *, restricted: bool) -> dict[str, Any]:
        """Draws the sample again from the population as it was, and compares that with the data of today."""
        row = self.pg.one("SELECT * FROM audit_samples WHERE id = %s", [sample_id])
        if row is None:
            raise NotFoundError("This sample does not exist.")
        frozen = [
            {"id": i, "at": at, "stratum": s, "risk": r}
            for i, at, s, r in json.loads(zlib.decompress(bytes(row["frozen"])))
        ]
        before = [i["id"] for i in row["items"]]
        replaced = {r["new"]: r["old"] for r in row["replaced"]}
        drawn = [replaced.get(i, i) for i in before]
        again = [
            i["id"]
            for i in choose(
                frozen,
                row["method"],
                row["size"],
                row["seed"],
                drawn if row["method"] == "judgment" else [],
            )
        ]
        today = {
            i["id"]
            for i in read(
                self.pg,
                self.db,
                row["population"],
                row["from_ts"],
                row["to_ts"],
                restricted=restricted,
            )
        }
        old = {i["id"] for i in frozen}
        return {"is_same": again == drawn, "population_is_intact": describe(frozen)["sha256"] == row["population_sha"],
                "population_then": len(old), "population_today": len(today), "gone": len(old - today), "new": len(today - old),
                "seed": row["seed"], "method": row["method"]}  # fmt: skip

    def replace(self, sample_id: UUID, data: Replacement, actor: str) -> dict[str, Any]:
        """The next item of the same draw, with the reason."""
        row = self.pg.one("SELECT * FROM audit_samples WHERE id = %s", [sample_id])
        if row is None:
            raise NotFoundError("This sample does not exist.")
        self._field(row["audit_id"], actor)
        if row["status"] != "open" or row["method"] in ("full", "judgment"):
            raise ConflictError("Items of this sample cannot be replaced.")
        have = [i["id"] for i in row["items"]]
        if data.id not in have:
            raise BadRequestError("This item is not in the sample.")
        frozen = [
            {"id": i, "at": at, "stratum": s, "risk": r}
            for i, at, s, r in json.loads(zlib.decompress(bytes(row["frozen"])))
        ]
        used = {*have, *(r["old"] for r in row["replaced"])}
        new = next((i for i in draw(frozen, row["seed"], len(frozen)) if i["id"] not in used), None)
        if new is None:
            raise ConflictError("There is no other item.")
        items = [
            {**new, "text": "", "result": "", "note": ""} if i["id"] == data.id else i
            for i in row["items"]
        ]
        replaced = [
            *row["replaced"],
            {"old": data.id, "new": new["id"], "why": data.why, "by": actor},
        ]
        self.pg.run(
            "UPDATE audit_samples SET items = %s, replaced = %s WHERE id = %s",
            [_json(items), _json(replaced), sample_id],
        )
        return self.sample(sample_id)

    def judge(
        self, sample_id: UUID, results: list[ItemResult], conclusion: str, actor: str
    ) -> dict[str, Any]:
        row = self.sample(sample_id)
        self._field(row["audit_id"], actor)
        if row["status"] != "open":
            raise ConflictError("This sample is finished.")
        given = {r.id: r for r in results}
        if set(given) != {i["id"] for i in row["items"]}:
            raise BadRequestError(f"Say for each of the {len(row['items'])} items how it was.")
        if any(r.result == "exception" and not r.note.strip() for r in results):
            raise BadRequestError("Say what was wrong with each exception.")
        items = [
            {**i, "result": given[i["id"]].result, "note": given[i["id"]].note}
            for i in row["items"]
        ]
        self.pg.run("UPDATE audit_samples SET items = %s, conclusion = %s, status = 'done', made_by = %s WHERE id = %s AND status = 'open'",
                    [_json(items), conclusion, actor, sample_id])  # fmt: skip
        return self.sample(sample_id)

    def review_sample(self, sample_id: UUID, actor: str, *, is_same: bool) -> dict[str, Any]:
        row = self.sample(sample_id)
        self._field(row["audit_id"], actor)
        if row["status"] != "done":
            raise ConflictError("This sample is not finished.")
        if is_same or row["made_by"] == actor:
            raise ForbiddenError("Somebody else of the team has to review your sample.")
        self.pg.run(
            "UPDATE audit_samples SET status = 'reviewed', reviewed_by = %s, reviewed_at = now() WHERE id = %s",
            [actor, sample_id],
        )
        return self.sample(sample_id)

    # --- requests -------------------------------------------------------------------------------------

    def ask(self, audit_id: UUID, data: RequestInput, actor: str) -> dict[str, Any]:
        self._field(audit_id, actor)
        return _plain(self.pg.one("INSERT INTO audit_requests (audit_id, title, details, asked_of, due_at, asked_by) VALUES "
                                  "(%s, %s, %s, %s, %s, %s) RETURNING *", [audit_id, data.title, data.details, data.asked_of.lower(),
                                  data.due_at, actor]))  # fmt: skip

    def requests(self, audit_id: UUID | None = None, asked_of: str = "") -> list[dict[str, Any]]:
        return [_plain(r) for r in self.pg.all(
            "SELECT *, status IN ('open', 'returned') AND due_at < now() AS is_late FROM audit_requests WHERE (%(a)s::uuid IS NULL OR "
            "audit_id = %(a)s) AND (%(w)s = '' OR asked_of = %(w)s) ORDER BY status = 'accepted', due_at LIMIT 1000",
            {"a": audit_id, "w": asked_of})]  # fmt: skip

    def answer(
        self, request_id: UUID, text: str, evidence: list[dict[str, str]], actor: str
    ) -> dict[str, Any]:
        row = self.pg.one("UPDATE audit_requests SET answer = %s, evidence = %s, status = 'answered', answered_by = %s, answered_at = now() "
                          "WHERE id = %s AND asked_of = %s AND status IN ('open', 'returned') RETURNING *",
                          [text, _json(evidence), actor, request_id, actor.lower()])  # fmt: skip
        if row is None:
            raise ForbiddenError("This request is not for you, or it was answered already.")
        return _plain(row)

    def settle(self, request_id: UUID, actor: str, *, accept: bool) -> dict[str, Any]:
        row = self.pg.one("SELECT audit_id FROM audit_requests WHERE id = %s", [request_id])
        if row is None:
            raise NotFoundError("This request does not exist.")
        self._field(row["audit_id"], actor)
        row = self.pg.one("UPDATE audit_requests SET status = %s, decided_by = %s WHERE id = %s AND status = 'answered' RETURNING *",
                          ["accepted" if accept else "returned", actor, request_id])  # fmt: skip
        if row is None:
            raise ConflictError("There is no answer to look at.")
        return _plain(row)

    def detail(self, audit_id: UUID) -> dict[str, Any]:
        audit = self.audits.get(audit_id)
        return {"audit": audit, "papers": self.papers_of(audit_id), "samples": [{k: v for k, v in s.items() if k != "items"} |
                {"exceptions": sum(i["result"] == "exception" for i in s["items"])} for s in self.samples(audit_id)],
                "requests": self.requests(audit_id), "findings": self.findings.all(audit_id=audit_id)}  # fmt: skip


def _json(value: Any) -> Jsonb:
    return Jsonb(json.loads(json.dumps(value, default=str)))


def _plain(row: dict[str, Any] | None) -> dict[str, Any]:
    return {k: v for k, v in (row or {}).items() if k not in ("tenant", "frozen")}
