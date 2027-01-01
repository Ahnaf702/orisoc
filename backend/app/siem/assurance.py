"""Readiness for an audit such as SOC 2: what a control is, how it was tested, and the evidence of
a period in one signed file.

OriSOC does not certify anybody and says so in every file. It keeps what people did and draws
samples that anybody can draw again. A test passes only when a person looked at every item of the
sample, and another person looked at the test. What is missing is named as missing.
"""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app import __version__
from app.core.clickhouse import Database
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.signing import SigningService
from app.services.store import Store, changes
from app.siem.controls import ControlService
from app.siem.evidence import pack
from app.siem.holds import Custody

MAX_ITEMS = 100_000
STATEMENT = (
    "This is a collection of evidence from OriSOC. It is not an audit report and not a certificate. "
    "Whether controls are suitable and worked is the conclusion of an independent auditor. OriSOC can "
    "show only what it recorded: controls outside of it need evidence from elsewhere."
)


@dataclass(frozen=True)
class Population:
    """All items of one kind in a period, from which a sample is drawn."""

    title: str
    source: Literal["audit", "database"]
    what: str  # the actions of the audit log, or a query
    about: str  # what to look for in an item


def _sql(table: str, time: str, text: str, where: str = "true") -> str:
    return (f"SELECT id::text AS id, {time} AS at, {text} AS text FROM {table} WHERE {where} "
            f"AND {time} >= %(a)s AND {time} < %(b)s ORDER BY {time}, id LIMIT {MAX_ITEMS + 1}")  # fmt: skip


POPULATIONS: dict[str, Population] = {
    "accounts_created": Population("Accounts that were made", "audit", "user.create",
                                   "Was the account asked for and approved?"),
    "accounts_changed": Population("Changes of accounts", "audit", "user.update",
                                   "Does a request exist, and were the rights right?"),
    "roles_changed": Population("Changes of roles", "audit", "role.save,role.delete",
                                "Who approved the change?"),
    "elevations": Population("Rights that were given for a time", "database", _sql(
        "elevations", "decided_at", "email || ': ' || array_to_string(permissions, ', ') || ', ' || ticket "
        "|| ', approved by ' || decided_by", "status IN ('active', 'ended', 'expired')"),
        "Does the ticket exist, and was the use looked at?"),
    "access_reviews": Population("Decisions of access reviews", "database", _sql(
        "access_review_items", "decided_at", "subject || ': ' || decision || ', ' || decided_by || ', ' || note",
        "decision <> ''"), "Is the reason good, and was what should go removed?"),
    "tokens": Population("Tokens for programs", "audit", "token.create,token.revoke", "Who answers for it?"),
    "rules_changed": Population("Changes of detection rules", "audit",
                                "detection.create,detection.update,detection.delete,proposal.approve,proposal.roll_back",
                                "Was the change tested and agreed?"),
    "settings_changed": Population("Changes of settings that have versions", "database",
                                   "SELECT id::text AS id, ts AS at, kind || ' ' || name || ', version ' || "
                                   "version || ': ' || change || ' by ' || actor AS text FROM config_history "
                                   f"WHERE ts >= %(a)s AND ts < %(b)s ORDER BY id LIMIT {MAX_ITEMS + 1}",
                                   "Was the change agreed, and by somebody else where that is needed?"),
    "cases_closed": Population("Cases that were closed", "database", _sql(
        "cases", "closed_at", "'#' || number || ' ' || severity || ': ' || resolution || ', opened ' || "
        "to_char(created_at, 'YYYY-MM-DD HH24:MI')", "closed_at IS NOT NULL"),
        "Were the times kept, and does the closing note say what was found?"),
    "response_actions": Population("Live response actions", "database", _sql(
        "response_actions", "requested_at", "kind || ' ' || target || ': ' || status || ', asked by ' || "
        "requested_by || ', decided by ' || decided_by", "mode = 'live'"), "Did another person approve it?"),
    "exports": Population("Approved exports", "database", _sql(
        "export_requests", "requested_at", "requested_by || ': ' || records || ' records, ' || status || "
        "', decided by ' || decided_by || ', ' || reason"), "Was the reason good?"),
    "playbook_runs": Population("Runs of playbooks", "database", _sql(
        "playbook_runs", "started_at", "name || ', version ' || version || ': ' || status"),
        "Did the version in use have an approval?"),
    "ai_approvals": Population("Approvals of language models", "audit", "ai.provider_approve,ai.provider_revoke",
                               "Were the terms of the provider looked at?"),
    "completeness": Population("Days of payment sources", "database",
                               "SELECT source_name || ' ' || business_date || ' ' || batch AS id, checked_at AS at, "
                               "source_name || ', ' || business_date || ' ' || batch || ': ' || status || "
                               "CASE WHEN explanation <> '' THEN ', ' || explanation ELSE '' END AS text "
                               "FROM reconciliations WHERE checked_at >= %(a)s AND checked_at < %(b)s "
                               f"ORDER BY business_date, source_name, batch LIMIT {MAX_ITEMS + 1}",
                               "Was every difference explained or repaired?"),
    "sign_ins": Population("Sign-ins to OriSOC, and those that were refused", "audit", "auth.login",
                                   "Were repeated failures noticed?"),
}  # fmt: skip


class TestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    control_id: UUID
    kind: Literal["design", "operation"]
    start: datetime
    end: datetime
    population: str = Field(default="", max_length=60)  # for operation
    sample_size: int = Field(default=25, ge=1, le=500)
    retest_of: UUID | None = None

    @model_validator(mode="after")
    def _whole(self) -> "TestInput":
        if self.start >= self.end:
            raise ValueError("the period ends before it begins")
        if self.kind == "operation" and self.population not in POPULATIONS:
            raise ValueError("name what the sample is drawn from")
        return self


class ItemResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=300)
    result: Literal["ok", "exception"]
    note: str = Field(default="", max_length=2000)


class TestResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[ItemResult] = Field(default_factory=list, max_length=500)
    design_ok: bool | None = None  # for a test of the design
    note: str = Field(min_length=10, max_length=5000)
    action: str = Field(default="", max_length=2000)  # what repairs an exception
    action_due: date | None = None


class ThirdParty(BaseModel):
    """A company or service that OriSOC or the team depends on."""

    model_config = ConfigDict(extra="forbid")
    service: str = Field(min_length=2, max_length=300)
    data: str = Field(default="", max_length=1000)  # which data it gets
    region: str = Field(default="", max_length=100)
    owner: str = Field(default="", max_length=254)
    contract: str = Field(default="", max_length=300)
    report: str = Field(default="", max_length=300)  # the last audit report of the company
    report_until: date | None = None
    reviewed_at: date | None = None
    review_days: int = Field(default=365, ge=1, le=1095)

    def gaps(self, today: date) -> list[str]:
        found = []
        if not self.report:
            found.append("There is no audit report of this company.")
        elif self.report_until and self.report_until < today:
            found.append("The audit report of this company is out of date.")
        if not self.reviewed_at or (today - self.reviewed_at).days > self.review_days:
            found.append("Nobody looked at this company in time.")
        return found


_TEST = ("id, control_id, kind, from_ts, to_ts, population, population_query, sample, seed, result, note, "
         "exceptions, action, action_due, retest_of, tested_by, tested_at, reviewed_by, reviewed_at")  # fmt: skip


def draw(items: list[dict[str, Any]], seed: str, size: int) -> list[dict[str, Any]]:
    """The same seed draws the same items, and nobody chooses them. Anybody can repeat it: the items
    with the smallest SHA-256 of the seed and their id."""
    ranked = sorted(items, key=lambda i: hashlib.sha256(f"{seed}:{i['id']}".encode()).hexdigest())
    return ranked[:size]


class AssuranceService:
    def __init__(
        self, pg: Postgres, db: Database, controls: ControlService, signing: SigningService,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self.pg, self.db, self.controls, self.signing, self._clock = (
            pg,
            db,
            controls,
            signing,
            clock,
        )
        self.third_parties = Store(pg, "third_party", ThirdParty, "company")
        self.custody = Custody(pg)

    def population(self, name: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        found = POPULATIONS.get(name)
        if found is None:
            raise BadRequestError("There is no such population.")
        if found.source == "database":
            rows = [dict(r) for r in self.pg.all(found.what, {"a": start, "b": end})]
        else:
            kind = "DateTime64(3, 'UTC')"
            rows = self.db.query(
                "SELECT toString(event_id) AS id, ts AS at, concat(action, ' ', resource, ' by ', actor_email, "
                f"' (', toString(outcome), ')') AS text FROM {self.db.app}.audit_log "
                f"WHERE action IN {{n:Array(String)}} AND ts >= {{a:{kind}}} AND ts < {{b:{kind}}} "
                f"ORDER BY ts, event_id LIMIT {MAX_ITEMS + 1}",
                {"n": found.what.split(","), "a": start, "b": end}, account="rw").dicts()  # fmt: skip
        if len(rows) > MAX_ITEMS:
            raise BadRequestError("There are too many items. Use a shorter period.")
        return rows

    def start(self, data: TestInput, actor: str) -> dict[str, Any]:
        self.controls.get(data.control_id)
        if data.end > self._clock():
            raise BadRequestError("The period is not over yet, so its items are not complete.")
        items = self.population(data.population, data.start, data.end) if data.population else []
        # From the population itself, so that nobody can look for a seed that suits.
        seed = hashlib.sha256(json.dumps(
            [str(data.control_id), data.population, data.start, data.end, [i["id"] for i in items]],
            default=str).encode()).hexdigest()[:32]  # fmt: skip
        sample = [{"id": i["id"], "at": i["at"], "text": i["text"], "result": "", "note": ""}
                  for i in draw(items, seed, data.sample_size)]  # fmt: skip
        nothing = data.kind == "operation" and not items
        row = self.pg.one(
            "INSERT INTO control_tests (control_id, kind, from_ts, to_ts, population, population_query, sample, "
            f"seed, result, note, retest_of, tested_by) VALUES ({', '.join(['%s'] * 12)}) RETURNING {_TEST}",
            [data.control_id, data.kind, data.start, data.end, len(items), data.population,
             Jsonb(json.loads(json.dumps(sample, default=str))), seed, "not_testable" if nothing else "open",
             "Nothing of this kind happened in the period, so nothing can be tested." if nothing else "",
             data.retest_of, actor])  # fmt: skip
        return dict(row or {})

    def tests(self, control_id: UUID | None = None) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            f"SELECT {_TEST} FROM control_tests WHERE %(c)s::uuid IS NULL OR control_id = %(c)s "
            "ORDER BY tested_at DESC LIMIT 1000", {"c": control_id})]  # fmt: skip

    def test(self, test_id: UUID) -> dict[str, Any]:
        row = self.pg.one(f"SELECT {_TEST} FROM control_tests WHERE id = %s", [test_id])
        if row is None:
            raise NotFoundError("This test does not exist.")
        return dict(row)

    def finish(self, test_id: UUID, data: TestResult, actor: str) -> dict[str, Any]:
        """Passed means: every item of the sample was looked at, and each was in order."""
        test = self.test(test_id)
        if test["result"] != "open":
            raise ConflictError("This test is finished.")
        given = {i.id: i for i in data.items}
        sample = test["sample"]
        if test["kind"] == "operation":
            if set(given) != {i["id"] for i in sample}:
                raise BadRequestError(f"Say for each of the {len(sample)} items how it was.")
            for item in sample:
                item["result"], item["note"] = given[item["id"]].result, given[item["id"]].note
            wrong = [i for i in sample if i["result"] == "exception"]
            if any(not i["note"].strip() for i in wrong):
                raise BadRequestError("Say what was wrong with each exception.")
            exceptions = len(wrong)
        else:
            if data.design_ok is None:
                raise BadRequestError("Say whether the design is suitable.")
            exceptions = int(not data.design_ok)
        if exceptions and not (data.action.strip() and data.action_due):
            raise BadRequestError("An exception needs an action and a day until when.")
        row = self.pg.one(
            "UPDATE control_tests SET sample = %s, result = %s, note = %s, exceptions = %s, action = %s, "
            "action_due = %s, tested_by = %s, tested_at = now() WHERE id = %s AND result = 'open' "
            f"RETURNING {_TEST}",
            [Jsonb(sample), "exception" if exceptions else "passed", data.note, exceptions, data.action,
             data.action_due, actor, test_id])  # fmt: skip
        if row is None:
            raise ConflictError("This test is finished.")
        self.custody.note(f"test:{test_id}", "finished", actor, result=row["result"], exceptions=exceptions,
                          sample=hashlib.sha256(json.dumps(sample, sort_keys=True).encode()).hexdigest())  # fmt: skip
        return dict(row)

    def review(self, test_id: UUID, actor: str, *, is_same: bool) -> dict[str, Any]:
        test = self.test(test_id)
        if test["result"] == "open":
            raise ConflictError("This test is not finished.")
        if is_same or test["tested_by"] == actor:
            raise ForbiddenError("Somebody else has to look at your test.")
        self.pg.run(
            "UPDATE control_tests SET reviewed_by = %s, reviewed_at = now() WHERE id = %s",
            [actor, test_id],
        )
        self.custody.note(f"test:{test_id}", "reviewed", actor, result=test["result"])
        return self.test(test_id)

    # --- one period --------------------------------------------------------------------------

    def state(self, start: datetime, end: datetime, framework: str = "") -> dict[str, Any]:
        """Each control with its tests of this period and what is missing. Nothing counts as good
        because nobody looked."""
        tests = [t for t in self.tests() if t["from_ts"] < end and t["to_ts"] > start]
        today = self._clock().date()
        found = []
        for control in self.controls.all():
            if framework and control.framework != framework:
                continue
            own = [t for t in tests if t["control_id"] == control.id]
            gaps = []
            if control.in_scope:
                if not control.owner:
                    gaps.append("Nobody is responsible for this control.")
                if not control.details.objective:
                    gaps.append("The goal of this control is not written down.")
                for kind, words in (("design", "the design"), ("operation", "the operation")):
                    done = [t for t in own if t["kind"] == kind and t["result"] != "open"]
                    if not done:
                        gaps.append(f"Nobody tested {words} in this period.")
                    elif not any(t["reviewed_at"] for t in done):
                        gaps.append(f"Nobody looked at the test of {words}.")
                    if any(t["result"] == "not_testable" for t in done[:1]):
                        gaps.append(f"There was nothing to test {words} with.")
                for test in own:
                    retested = any(
                        t["retest_of"] == test["id"] and t["result"] == "passed" for t in own
                    )
                    if test["result"] == "exception" and not retested:
                        late = test["action_due"] and test["action_due"] < today
                        gaps.append(
                            "An exception is open" + (", and its time is over." if late else ".")
                        )
            state = "out_of_scope" if not control.in_scope else "gaps" if gaps else "tested"
            found.append({"control": control, "tests": own, "gaps": gaps, "state": state})
        companies = [{"name": r.name, **r.data.model_dump(), "gaps": r.data.gaps(today)}
                     for r in self.third_parties.all()]  # fmt: skip
        return {
            "statement": STATEMENT, "start": start, "end": end, "controls": found, "companies": companies,
            "counts": {s: sum(f["state"] == s for f in found) for s in ("tested", "gaps", "out_of_scope")},
        }  # fmt: skip

    def bundle(self, start: datetime, end: datetime, framework: str, actor: str) -> bytes:
        """One signed file for a period. It holds no events and no content of cases."""
        now, state = self._clock(), self.state(start, end, framework)
        files = {
            "README.txt": (
                f"Evidence for {framework or 'all controls'}\nfrom {start:%Y-%m-%d} to {end:%Y-%m-%d} (UTC)\n\n"
                f"{STATEMENT}\n\nMade {now:%Y-%m-%d %H:%M} UTC by {actor} with OriSOC {__version__}, tenant "
                f"{self.pg.tenant}.\n\n"
                "controls.json     each control, its tests, and what is missing\n"
                "populations/      every item that samples were drawn from, and the number of each kind\n"
                "changes.json      changes of settings that have versions\n"
                "companies.json    third parties\n"
                "custody.json      who finished and reviewed tests, as a chain of hashes\n"
                "A sample is drawn again like this: take the ids of the population, and sort them by the\n"
                "SHA-256 of 'seed:id'. The first ones are the sample.\n"),
            "controls.json": _json(state["controls"]),
            "companies.json": _json(state["companies"]),
            "changes.json": _json(changes(self.pg, start, end)),
            "custody.json": _json([e for e in self.custody.entries("", 100_000)
                                   if str(e["subject"]).startswith("test:")]),
        }  # fmt: skip
        counts: dict[str, dict[str, Any]] = {}
        used = {t["population_query"] for c in state["controls"] for t in c["tests"]} - {""}
        for name, population in POPULATIONS.items():
            try:
                items = self.population(name, start, end)
            except BadRequestError as exc:
                counts[name] = {"title": population.title, "problem": exc.message}
                continue
            counts[name] = {"title": population.title, "items": len(items)}
            if name in used:
                files[f"populations/{name}.json"] = _json(items)
        files["populations/counts.json"] = _json(counts)
        content = pack({n: t.encode() for n, t in files.items()}, now, self.signing,
                       {"kind": "audit", "framework": framework, "from": start, "to": end,
                        "made_by": actor})  # fmt: skip
        self.custody.note("audit", "bundle", actor, framework=framework, start=start, end=end,
                          sha256=hashlib.sha256(content).hexdigest())  # fmt: skip
        return content


def _json(value: Any) -> str:
    def plain(item: Any) -> Any:
        return item.model_dump(mode="json") if hasattr(item, "model_dump") else str(item)

    return json.dumps(value, default=plain, ensure_ascii=False, indent=1) + "\n"
