"""Which laws, guidelines and standards an organization has to follow, as its own people decided.

A pack only proposes. A person says whether an instrument applies, for which systems and with which
numbers, and a second person approves it. Every version stays, so an old assessment can be repeated
with the obligations of its time. Where two obligations ask for different numbers, both are shown:
people decide, and nothing is chosen silently.
"""

import hashlib
import json
from collections import defaultdict
from datetime import UTC, date, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.compliance.packs import Clause, Conditions, Instrument, Stage, instrument, packs
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Record, Store

Status = Literal["review", "approved", "rejected"]


class Profile(BaseModel):
    """What an organization is and does. It decides which packs are worth a look."""

    model_config = ConfigDict(extra="forbid")
    legal_entity: str = Field(default="", max_length=200)
    jurisdictions: list[str] = Field(default_factory=lambda: ["BD"], max_length=30)
    licenses: list[str] = Field(default_factory=list, max_length=30)
    products: list[str] = Field(default_factory=list, max_length=50)
    data_places: list[str] = Field(default_factory=list, max_length=30)
    payment_channels: list[str] = Field(default_factory=list, max_length=30)
    is_critical: bool | None = None  # named as critical infrastructure. None: nobody said
    outsourced: list[str] = Field(default_factory=list, max_length=50)
    contracts: list[str] = Field(default_factory=list, max_length=50)


class ClauseChoice(BaseModel):
    """What the organization decided about one clause."""

    model_config = ConfigDict(extra="forbid")
    applies: bool = True
    why: str = Field(default="", max_length=2000)
    conditions: Conditions | None = None  # instead of the proposed ones
    hours: dict[Stage, int] | None = None  # for a duty, instead of the proposed ones

    @model_validator(mode="after")
    def _reason(self) -> "ClauseChoice":
        if not self.applies and len(self.why.strip()) < 10:
            raise ValueError("say why this clause does not apply")
        return self


class ObligationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pack: str = Field(max_length=60)
    instrument: str = Field(max_length=60)
    applies: bool
    why: str = Field(min_length=10, max_length=4000)  # the reason for either answer
    services: str = Field(default="", max_length=1000)
    sources: list[str] = Field(default_factory=list, max_length=500)  # empty: all log sources
    owner: str = Field(min_length=3, max_length=254)
    next_review: date
    clauses: dict[str, ClauseChoice] = Field(default_factory=dict, max_length=500)
    own_clauses: list[Clause] = Field(
        default_factory=list, max_length=200
    )  # entered from the source


class Obligation(ObligationInput):
    content: Instrument  # as it was in the pack at that time
    pack_version: str
    sha: str
    proposed_by: str
    decided_by: str = ""
    decided_at: datetime | None = None

    def all_clauses(self) -> list[Clause]:
        own = {c.id for c in self.own_clauses}
        return [c for c in self.content.clauses if c.id not in own] + self.own_clauses

    def conditions(self, clause: Clause) -> Conditions:
        choice = self.clauses.get(clause.id)
        return choice.conditions if choice and choice.conditions else clause.conditions

    def is_asked(self, clause: Clause) -> bool:
        choice = self.clauses.get(clause.id)
        return clause.force != "information" and (choice is None or choice.applies)


def content_sha(item: Instrument) -> str:
    text = json.dumps(item.model_dump(mode="json"), sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class ObligationService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg
        self.store = Store(pg, "obligation", Obligation, "obligation")
        self.profiles = Store(pg, "organization", Profile, "organization")

    def profile(self) -> Profile:
        found = self.profiles.named("profile")
        return found.data if found else Profile()

    def save_profile(self, data: Profile, actor: str) -> Profile:
        found = self.profiles.named("profile")
        if found:
            return self.profiles.update(found.id, "profile", data, actor).data
        return self.profiles.create("profile", data, actor).data

    def catalog(self) -> list[dict[str, Any]]:
        """Every instrument, whether its pack fits the profile, and what was decided."""
        places = set(self.profile().jurisdictions) | {"*"}
        known = {(r.data.pack, r.data.instrument): r for r in self.store.all()}
        return [{
            "pack": p.id, "pack_title": p.title, "pack_version": p.version, "asks": p.asks,
            "fits": bool(places & set(p.jurisdictions)), "instrument": i,
            "decision": {"id": r.id, "status": r.status, "applies": r.data.applies, "why": r.data.why, "version": r.version,
                         "owner": r.data.owner, "next_review": r.data.next_review,
                         "is_old": r.data.sha != content_sha(i)} if (r := known.get((p.id, i.id))) else None,
        } for p in packs() for i in p.instruments]  # fmt: skip

    def propose(self, data: ObligationInput, actor: str, version: int = 0) -> Record[Obligation]:
        found = instrument(data.pack, data.instrument)
        if found is None:
            raise NotFoundError("This instrument is in no pack.")
        pack, item = found
        known = {c.id: c for c in [*item.clauses, *data.own_clauses]}
        if lost := set(data.clauses) - set(known):
            raise BadRequestError(f"There is no clause {sorted(lost)[0]}.")
        for name, choice in data.clauses.items():
            duty = known[name].duty
            if choice.hours and (duty is None or set(choice.hours) != set(duty.stages)):
                raise BadRequestError(f"{name} has other steps to report.")
        full = Obligation(**data.model_dump(), content=item, pack_version=pack.version, sha=content_sha(item),
                          proposed_by=actor)  # fmt: skip
        name = f"{data.pack}/{data.instrument}"
        before = self.store.named(name)
        if before is None:
            return self.store.create(name, full, actor, status="review")
        return self.store.update(
            before.id, name, full, actor, version, status="review", change="proposed"
        )

    def decide(
        self, record_id: UUID, version: int, actor: str, *, approve: bool, is_same: bool
    ) -> Record[Obligation]:
        record = self.store.get(record_id)
        if record.status != "review":
            raise ConflictError("This was decided already.")
        if is_same or record.data.proposed_by == actor:
            raise ForbiddenError("Somebody else has to approve what you proposed.")
        item = record.data
        if approve and item.applies:
            open_ = [c.id for c in item.all_clauses() if item.is_asked(c) and c.unconfirmed
                     and not (item.clauses.get(c.id) and len(item.clauses[c.id].why) >= 10)]  # fmt: skip
            if open_:
                raise ConflictError(
                    f"Nobody confirmed {', '.join(open_[:3])}. Read the source, and say in the clause what it asks for."
                )
        data = item.model_copy(update={"decided_by": actor, "decided_at": datetime.now(UTC)})
        return self.store.update(record_id, record.name, data, actor, version,
                                 status="approved" if approve else "rejected",
                                 change="approved" if approve else "rejected")  # fmt: skip

    def valid(self, at: datetime | None = None) -> list[Record[Obligation]]:
        """The approved ones that apply, now or as they were at a moment. A change that waits for its
        approval leaves the approved version before it in force."""
        rows = self.pg.all(
            "SELECT DISTINCT ON (h.record_id) h.record_id AS id, h.name, h.status, h.version, h.data, h.actor AS "
            "created_by, h.ts AS created_at, h.actor AS updated_by, h.ts AS updated_at FROM config_history h WHERE "
            "h.kind = 'obligation' AND h.status = 'approved' AND h.ts <= %(at)s AND NOT EXISTS (SELECT 1 FROM "
            "config_history d WHERE d.record_id = h.record_id AND d.status = 'deleted' AND d.ts <= %(at)s) "
            "ORDER BY h.record_id, h.version DESC", {"at": at or datetime.now(UTC)})  # fmt: skip
        found = [self.store._read(r) for r in rows]
        return sorted((r for r in found if r.data.applies), key=lambda r: r.name)

    def numbers(self, name: str, at: datetime | None = None) -> list[dict[str, Any]]:
        """What the obligations ask for one condition, such as retention_days."""
        return [{"obligation": r.data.content.name, "clause": c.id, "value": value, "sources": r.data.sources}
                for r in self.valid(at) for c in r.data.all_clauses() if r.data.is_asked(c)
                and (value := r.data.conditions(c).given().get(name)) is not None]  # fmt: skip

    def conflicts(self) -> list[dict[str, Any]]:
        """Conditions for the same systems with different numbers."""
        found = []
        for name in Conditions.model_fields:
            asked = self.numbers(name)
            groups: dict[int, list[dict[str, Any]]] = defaultdict(list)
            for item in asked:
                groups[item["value"]].append(item)
            if len(groups) > 1:
                found.append({"condition": name, "values": [
                    {"value": v, "asked_by": [f"{i['obligation']} {i['clause']}" for i in items],
                     "sources": sorted({s for i in items for s in i["sources"]}) or ["all"]}
                    for v, items in sorted(groups.items())]})  # fmt: skip
        return found

    def reviews_due(self, today: date) -> list[dict[str, Any]]:
        return [{"id": r.id, "name": r.data.content.name, "edition": r.data.content.edition, "owner": r.data.owner,
                 "since": r.data.next_review} for r in self.store.all() if r.data.next_review <= today]  # fmt: skip
