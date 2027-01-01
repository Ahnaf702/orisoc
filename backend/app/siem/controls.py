"""Which rules, sources and searches stand behind a control of a framework.

OriSOC knows the numbers of a few controls that are about logging and monitoring, and describes
them in its own words. The text of the frameworks belongs to their publishers. A state here says
whether evidence exists. It never says that an organization complies: an auditor does.
"""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import AppError, BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.services.semantic import TimeRange
from app.siem.health import HealthService
from app.siem.logs import LogSearchService
from app.siem.query import QueryError, parse_query
from app.siem.sources import SourceService

SOC2 = "SOC 2"  # the Trust Services Criteria, described in our own words
State = Literal["out_of_scope", "mapped", "insufficient", "evidence", "reviewed"]


class SavedQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=200)
    query: str = Field(min_length=1, max_length=2000)


class Mapping(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sources: list[str] = Field(default_factory=list, max_length=100)  # names of log sources
    rules: list[str] = Field(default_factory=list, max_length=200)  # codes or names
    searches: list[SavedQuery] = Field(default_factory=list, max_length=20)


class ControlDetails(BaseModel):
    """What an auditor asks about a control."""

    model_config = ConfigDict(extra="forbid")
    objective: str = Field(default="", max_length=2000)
    risk: str = Field(default="", max_length=2000)  # what happens without it
    category: str = Field(default="", max_length=60)
    nature: Literal["", "manual", "automated", "both"] = ""
    frequency: Literal[
        "", "continuous", "daily", "weekly", "monthly", "quarterly", "yearly", "on_event"
    ] = ""
    systems: list[str] = Field(default_factory=list, max_length=50)
    population: str = Field(default="", max_length=60)  # where samples come from
    outside: str = Field(default="", max_length=2000)  # evidence that OriSOC does not have


class ControlInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    framework: str = Field(min_length=2, max_length=80)
    edition: str = Field(min_length=1, max_length=40)
    control: str = Field(min_length=1, max_length=40)
    title: str = Field(min_length=3, max_length=300)
    owner: str = Field(default="", max_length=254)
    in_scope: bool = True
    evidence: Mapping = Mapping()
    exceptions: str = Field(default="", max_length=4000)
    review_days: int = Field(default=90, ge=1, le=1095)
    details: ControlDetails = ControlDetails()


class Control(ControlInput):
    id: UUID
    reviewed_at: datetime | None
    reviewed_by: str
    updated_by: str
    updated_at: datetime


def _set(framework: str, edition: str, *items: tuple[str, str]) -> list[ControlInput]:
    return [ControlInput(framework=framework, edition=edition, control=n, title=t)
            for n, t in items]  # fmt: skip


TEMPLATES: list[ControlInput] = [
    *_set("PCI DSS", "4.0.1",
          ("8.3.4", "Accounts are locked after repeated failed sign-ins"),
          ("10.2.1", "Audit logs are on for all systems with card data"),
          ("10.4.1", "Security events are looked at every day"),
          ("10.5.1", "Audit logs are kept for a year, and three months are at hand"),
          ("10.7.2", "Somebody hears of it when a security system fails"),
          ("11.5.1", "Intrusions into the network are noticed"),
          ("12.10.5", "Alerts of the monitoring are part of the incident plan")),
    *_set("ISO/IEC 27001", "2022",
          ("A.5.7", "Information about threats is collected and used"),
          ("A.5.25", "Events are judged, and it is decided which are incidents"),
          ("A.5.26", "Incidents are answered in the agreed way"),
          ("A.5.28", "Evidence is collected and kept so that it can be used"),
          ("A.8.2", "Privileged access is limited and watched"),
          ("A.8.8", "Technical vulnerabilities are known and treated"),
          ("A.8.15", "Logs are made, kept, protected and analyzed"),
          ("A.8.16", "Networks, systems and applications are watched for unusual behavior")),
    *_set("NIST CSF", "2.0",
          ("ID.RA-01", "Vulnerabilities of assets are found and written down"),
          ("DE.CM-01", "Networks are watched for harmful events"),
          ("DE.CM-03", "The activity of people is watched for harmful events"),
          ("DE.CM-09", "Computers and software are watched for harmful events"),
          ("DE.AE-02", "Harmful events are analyzed to understand them"),
          ("RS.MA-01", "The incident plan is carried out once an incident is declared")),
    *[ControlInput(framework=SOC2, edition="2017 criteria, 2022 points of focus", control=n, title=t,
                   details=ControlDetails(category=c)) for n, t, c in (
        ("CC1.3", "Roles, duties and reporting lines for security are written down", "management"),
        ("CC1.4", "People who work on security have the knowledge for it", "management"),
        ("CC2.1", "Information that controls need is complete and right", "monitoring"),
        ("CC2.2", "People inside know what they have to do for security, and how to report", "management"),
        ("CC2.3", "Customers and others outside learn what concerns them", "management"),
        ("CC3.2", "Risks for the goals are found and judged", "risk"),
        ("CC3.3", "The possibility of fraud is part of the risk assessment", "risk"),
        ("CC3.4", "Changes that matter for the controls are noticed", "risk"),
        ("CC4.1", "Somebody checks regularly whether the controls work", "monitoring"),
        ("CC4.2", "Weak points are told to those who can repair them, in time", "monitoring"),
        ("CC5.2", "Controls over technology are chosen and built for the risks", "risk"),
        ("CC5.3", "Policies say what is expected, and procedures put them into practice", "management"),
        ("CC6.1", "Only known people and programs reach systems and data", "access"),
        ("CC6.2", "Accounts are made after an approval, and removed when they are not needed", "access"),
        ("CC6.3", "Rights follow the work of a person, with few rights and separated duties", "access"),
        ("CC6.6", "Access from outside the network is protected", "access"),
        ("CC6.7", "Data is protected when it is moved, and only some people may move it", "access"),
        ("CC6.8", "Harmful software is kept out or found", "operations"),
        ("CC7.1", "New weak points and changes of the configuration are found", "operations"),
        ("CC7.2", "Systems are watched for signs of attacks, failures and mistakes", "operations"),
        ("CC7.3", "Events are judged, and it is decided which are incidents", "operations"),
        ("CC7.4", "Incidents are answered in the agreed way", "operations"),
        ("CC7.5", "After an incident the service is restored, and the cause is treated", "operations"),
        ("CC8.1", "Changes are asked for, tested, approved and written down", "change"),
        ("CC9.1", "The risk of an interruption of the service is reduced", "risk"),
        ("CC9.2", "Suppliers and partners are known, judged and watched", "risk"),
        ("A1.1", "Capacity is watched, and there is enough of it", "availability"),
        ("A1.2", "Backups, replacement systems and the environment fit the goals", "availability"),
        ("A1.3", "The recovery plan is tested", "availability"),
        ("C1.1", "Confidential information is known and protected", "confidentiality"),
        ("C1.2", "Confidential information is destroyed when its time is over", "confidentiality"),
        ("PI1.2", "Input is complete and right", "processing"),
        ("PI1.3", "Processing is complete and right, and failures are found", "processing"),
        ("PI1.5", "Stored items are kept complete and right", "processing"),
    )],
]  # fmt: skip

_COLUMNS = ("id, framework, edition, control, title, owner, in_scope, evidence, exceptions, "
            "review_days, details, reviewed_at, reviewed_by, updated_by, updated_at")  # fmt: skip


class ControlService:
    def __init__(
        self, pg: Postgres, logs: LogSearchService, health: HealthService, sources: SourceService
    ) -> None:
        self.pg, self.logs, self.health, self.sources = pg, logs, health, sources

    def all(self) -> list[Control]:
        rows = self.pg.all(f"SELECT {_COLUMNS} FROM controls ORDER BY framework, edition, control")
        return [Control(**r) for r in rows]

    def get(self, control_id: UUID) -> Control:
        row = self.pg.one(f"SELECT {_COLUMNS} FROM controls WHERE id = %s", [control_id])
        if row is None:
            raise NotFoundError("This control does not exist.")
        return Control(**row)

    @staticmethod
    def _check(data: ControlInput) -> dict[str, Any]:
        for search in data.evidence.searches:
            try:
                parse_query(search.query)
            except QueryError as exc:
                raise BadRequestError(f"{search.title}: {exc}") from exc
        return {
            **data.model_dump(exclude={"evidence", "details"}),
            "details": data.details.model_dump_json(),
            "evidence": data.evidence.model_dump_json(),
        }

    def create(self, data: ControlInput, actor: str) -> Control:
        row = self.pg.one(
            "INSERT INTO controls (framework, edition, control, title, owner, in_scope, evidence, "
            "exceptions, review_days, details, updated_by) VALUES (%(framework)s, %(edition)s, "
            "%(control)s, %(title)s, %(owner)s, %(in_scope)s, %(evidence)s, %(exceptions)s, "
            f"%(review_days)s, %(details)s, %(actor)s) ON CONFLICT DO NOTHING RETURNING {_COLUMNS}",
            {**self._check(data), "actor": actor},
        )
        if row is None:
            raise ConflictError("This control is here already.")
        return Control(**row)

    def update(self, control_id: UUID, data: ControlInput, actor: str) -> Control:
        """A change takes the review back: what was looked at was something else."""
        row = self.pg.one(
            "UPDATE controls SET framework = %(framework)s, edition = %(edition)s, "
            "control = %(control)s, title = %(title)s, owner = %(owner)s, "
            "in_scope = %(in_scope)s, evidence = %(evidence)s, exceptions = %(exceptions)s, "
            "review_days = %(review_days)s, details = %(details)s, reviewed_at = NULL, reviewed_by = '', "
            f"updated_by = %(actor)s, updated_at = now() WHERE id = %(id)s RETURNING {_COLUMNS}",
            {**self._check(data), "actor": actor, "id": control_id},
        )
        if row is None:
            raise NotFoundError("This control does not exist.")
        return Control(**row)

    def delete(self, control_id: UUID) -> None:
        if not self.pg.run("DELETE FROM controls WHERE id = %s", [control_id]):
            raise NotFoundError("This control does not exist.")

    def add_templates(self, framework: str, actor: str) -> int:
        found = [t for t in TEMPLATES if t.framework == framework]
        if not found:
            raise BadRequestError("There is no list for this framework.")
        added = 0
        for item in found:
            try:
                self.create(item, actor)
                added += 1
            except ConflictError:
                continue  # it is here, perhaps with changes
        return added

    def review(self, control_id: UUID, actor: str, days: int) -> dict[str, Any]:
        """A person looked at the evidence. Without evidence there is nothing to look at."""
        found = self.evidence(self.get(control_id), days)
        if found["state"] not in ("evidence", "reviewed"):
            raise ConflictError("There is not enough evidence yet: " + " ".join(found["gaps"][:3]))
        self.pg.run("UPDATE controls SET reviewed_at = now(), reviewed_by = %s WHERE id = %s",
                    [actor, control_id])  # fmt: skip
        return self.evidence(self.get(control_id), days)

    def evidence(self, control: Control, days: int = 30) -> dict[str, Any]:
        """What there is for a period, and what is missing."""
        end = datetime.now(UTC)
        period = TimeRange(start=end - timedelta(days=days), end=end)
        gaps: list[str] = []
        mapping = control.evidence
        known = {s.name: s for s in self.sources.all()} if mapping.sources else {}
        sources = []
        for name in mapping.sources:
            source = known.get(name)
            count = self._count(f'source_name:"{name}"', period, gaps) if source else 0
            state = source.state if source else "unknown"
            if source is None:
                gaps.append(f"There is no log source named {name}.")
            elif count == 0:
                gaps.append(f"{name} sent nothing in this period.")
            elif state == "silent":
                gaps.append(f"{name} is silent now.")
            sources.append({"name": name, "events": count, "state": state})
        states = self.health.rule_states() if mapping.rules else []
        rules = []
        for wanted in mapping.rules:
            rule = next((r for r in states if wanted in (r.code, r.name)), None)
            if rule is None:
                gaps.append(f"There is no rule {wanted}.")
                continue
            if rule.state != "live":
                gaps.append(f"{rule.code or rule.name}: {rule.gap}")
            rules.append({"rule": rule.code or rule.name, "name": rule.name, "state": rule.state,
                          "last_run": rule.last_run, "alerts_7d": rule.alerts_7d})  # fmt: skip
        searches = []
        for search in mapping.searches:
            count = self._count(search.query, period, gaps)
            if count == 0:
                gaps.append(f"The search \u201c{search.title}\u201d finds nothing. That can be "
                            "good, and a person has to say so.")  # fmt: skip
            searches.append({**search.model_dump(), "events": count})
        is_mapped = bool(mapping.sources or mapping.rules or mapping.searches)
        is_fresh = bool(
            control.reviewed_at and end - control.reviewed_at < timedelta(days=control.review_days)
        )
        hard = [g for g in gaps if not g.startswith("The search ")]
        state_now: State = (
            "out_of_scope" if not control.in_scope else "mapped" if not is_mapped
            else "insufficient" if hard else "reviewed" if is_fresh else "evidence"
        )  # fmt: skip
        return {
            "control": control, "state": state_now, "from": period.start, "to": period.end,
            "sources": sources, "rules": rules, "searches": searches, "gaps": gaps,
            "next_review": control.reviewed_at + timedelta(days=control.review_days)
            if control.reviewed_at else None,
        }  # fmt: skip

    def _count(self, query: str, period: TimeRange, gaps: list[str]) -> int:
        try:
            where, params = self.logs.where(query, period)
            sql = f"SELECT count() FROM {self.logs.table} WHERE {where}"
            return int(self.logs.db.query(sql, params).rows[0][0])
        except AppError as exc:
            gaps.append(f"A search could not be answered: {exc.message}")
            return 0
