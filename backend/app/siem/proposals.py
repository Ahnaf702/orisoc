"""Changes of detection rules that somebody has to look at before they count.

A proposal comes from a person, from an imported file, or from alerts that turned out to be
harmless. It is compared with the rule as it is, on the same events. It can run for some days
without raising alerts. Another person approves or rejects it, and can take it back later.
Nothing here changes a rule before that.
"""

import json
import time
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.core.clickhouse import Database
from app.core.errors import (
    AppError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)
from app.core.postgres import Postgres
from app.siem import sigma
from app.siem.alerts import Alert, AlertService
from app.siem.detections import Rule, RuleException, RuleInput, RuleService, in_words
from app.siem.engine import SEPARATOR, Engine, Episode, merge_episodes
from app.siem.query import field_query, parse_query, simple_terms

Kind = Literal["change", "import", "tuning"]
Status = Literal["open", "trial", "approved", "rejected", "rolled_back"]
MAX_HOURS = 720
EXAMPLES = 20
KEEP_HITS = 500
# Tuning
DAYS = 30
MIN_ALERTS = 3
EXCEPTION_DAYS = 90


class ProposalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: UUID | None = None
    reason: str = Field(min_length=5, max_length=2000)
    proposed: RuleInput


class Proposal(BaseModel):
    id: UUID
    rule_id: UUID | None
    kind: Kind
    title: str
    reason: str
    proposed: dict[str, Any] | None
    base: dict[str, Any] | None
    evidence: dict[str, Any]
    comparison: dict[str, Any] | None
    status: Status
    created_by: str
    created_at: datetime
    decided_by: str
    decided_at: datetime | None
    decision: str
    trial_until: datetime | None
    trial_hits: list[dict[str, Any]]

    @property
    def problems(self) -> list[str]:
        return list(self.evidence.get("problems", []))


class ImportResult(BaseModel):
    title: str
    source_id: str
    result: Literal["new", "update", "same", "unsupported"]
    proposal_id: UUID | None = None
    problems: list[str] = []
    warnings: list[str] = []
    needs: dict[str, str] = {}
    log_source: dict[str, str] = {}
    query: str = ""
    similar: list[str] = []


_COLUMNS = (
    "id, rule_id, kind, title, reason, proposed, base, evidence, comparison, status, "
    "created_by, created_at, decided_by, decided_at, decision, trial_until, trial_hits"
)


def plain(rule: RuleInput) -> dict[str, Any]:
    return rule.model_dump(mode="json", include=set(RuleInput.model_fields))


class ProposalService:
    def __init__(self, pg: Postgres, db: Database, engine: Engine, alerts: AlertService) -> None:
        self.pg, self.db, self.engine, self.alerts = pg, db, engine, alerts
        self.rules = RuleService(db)

    # --- reading -----------------------------------------------------------------------------

    def all(self, status: str = "") -> list[Proposal]:
        rows = self.pg.all(
            f"SELECT {_COLUMNS} FROM rule_proposals WHERE %(s)s = '' OR status = %(s)s "
            "ORDER BY status IN ('open', 'trial') DESC, created_at DESC LIMIT 500", {"s": status},
        )  # fmt: skip
        return [self._read(r) for r in rows]

    def get(self, number: UUID) -> Proposal:
        row = self.pg.one(f"SELECT {_COLUMNS} FROM rule_proposals WHERE id = %s", [number])
        if row is None:
            raise NotFoundError("This proposal does not exist.")
        return self._read(row)

    @staticmethod
    def _read(row: dict[str, Any]) -> Proposal:
        return Proposal(**{**row, "proposed": row["proposed"] or None})

    # --- comparing ---------------------------------------------------------------------------

    def compare(
        self, current: RuleInput | None, proposed: RuleInput, hours: int = 168,
        rule_id: UUID | None = None,
    ) -> dict[str, Any]:  # fmt: skip
        """Both versions on the same events. Raises no alert and acts on nothing."""
        if not 1 <= hours <= MAX_HOURS:
            raise BadRequestError(f"Compare between 1 and {MAX_HOURS} hours.")
        end = datetime.now(UTC)
        start = end - timedelta(hours=hours)
        before = self._episodes(current, start, end) if current else ([], 0)
        after = self._episodes(proposed, start, end)
        old, new = before[0], after[0]
        kept = [e for e in new if any(_same(e, o) for o in old)]
        added = [e for e in new if not any(_same(e, o) for o in old)]
        removed = [o for o in old if not any(_same(o, e) for e in new)]
        lost = self._lost(rule_id, removed) if rule_id else []
        return {
            "from": start.isoformat(), "to": end.isoformat(), "hours": hours,
            "before": len(old), "after": len(new), "unchanged": len(kept),
            "added": len(added), "removed": len(removed),
            "added_examples": self._examples(added), "removed_examples": self._examples(removed),
            "per_day_before": round(len(old) * 24 / hours, 1),
            "per_day_after": round(len(new) * 24 / hours, 1),
            "ms_before": before[1], "ms_after": after[1],
            # Alerts that people confirmed, and that the proposed rule would not raise.
            "lost_confirmed": lost,
        }  # fmt: skip

    def _episodes(
        self, data: RuleInput, start: datetime, end: datetime
    ) -> tuple[list[Episode], int]:
        rule = Rule(id=uuid4(), **data.model_dump(include=set(RuleInput.model_fields)))
        started = time.perf_counter()
        found = merge_episodes(
            self.engine.evaluator.evaluate(rule, start, end),
            timedelta(minutes=rule.suppress_minutes),
        )
        return found, round((time.perf_counter() - started) * 1000)

    def _examples(self, episodes: list[Episode]) -> list[dict[str, Any]]:
        latest = sorted(episodes, key=lambda e: e.last, reverse=True)[:EXAMPLES]
        return [_hit(e) for e in latest]

    def _confirmed(self, rule_id: UUID | None = None) -> list[Alert]:
        """Alerts in cases that somebody closed as a real incident."""
        rows = self.pg.all(
            "SELECT DISTINCT a.alert_id FROM case_alerts a JOIN cases c ON c.id = a.case_id "
            "WHERE c.status = 'closed' AND c.resolution = 'true_positive' "
            "AND c.closed_at > now() - INTERVAL '365 days' LIMIT 5000"
        )
        found = self.alerts.many([r["alert_id"] for r in rows]) if rows else []
        return [a for a in found if rule_id in (None, a.rule_id)]

    def _lost(self, rule_id: UUID, removed: list[Episode]) -> list[dict[str, Any]]:
        groups = {SEPARATOR.join(e.key): e for e in removed}
        return [
            {"alert_id": str(a.id), "title": a.title}
            for a in self._confirmed(rule_id)
            if (e := groups.get(a.group_key)) and e.first <= a.last_seen and a.first_seen <= e.last
        ]

    # --- making ------------------------------------------------------------------------------

    def create(self, data: ProposalInput, actor: str) -> Proposal:
        rule = self.rules.get(data.rule_id) if data.rule_id else None
        if rule and plain(rule) == plain(data.proposed):
            raise BadRequestError("The proposal changes nothing.")
        comparison = self.compare(rule, data.proposed, rule_id=data.rule_id)
        return self._insert(
            "change", data.proposed.name, data.reason, data.proposed, rule, {}, actor, comparison
        )

    def _insert(
        self, kind: Kind, title: str, reason: str, proposed: RuleInput | None, base: Rule | None,
        evidence: dict[str, Any], actor: str, comparison: dict[str, Any] | None = None,
    ) -> Proposal:  # fmt: skip
        row = self.pg.one(
            "INSERT INTO rule_proposals (rule_id, kind, title, reason, proposed, base, evidence, "
            f"comparison, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
            f"RETURNING {_COLUMNS}",
            [base.id if base else None, kind, title[:200], reason[:2000],
             json.dumps(plain(proposed) if proposed else {}),
             json.dumps(plain(base)) if base else None, json.dumps(evidence, default=str),
             json.dumps(comparison) if comparison else None, actor],
        )  # fmt: skip
        if row is None:
            raise ConflictError("The proposal was not stored.")
        return self._read(row)

    def import_sigma(
        self, text: str, file_name: str, actor: str, *, dry_run: bool
    ) -> list[ImportResult]:
        """`dry_run` shows what would happen. Importing a file again changes nothing."""
        rules = self.rules.all()
        waiting = [p for p in self.all() if p.kind == "import" and p.status in ("open", "trial")]
        results = []
        for item in sigma.read(text, file_name):
            result = ImportResult(
                title=item.title, source_id=item.source_id, result="new", problems=item.problems,
                warnings=item.warnings, needs=item.needs, log_source=item.log_source,
            )  # fmt: skip
            results.append(result)
            digest, number = item.origin["sha256"], item.source_id

            def is_same(origin: dict[str, Any], _d: str = digest, _n: str = number) -> bool:
                return origin.get("sha256") == _d or (bool(_n) and origin.get("id") == _n)

            open_one = next((p for p in waiting if is_same(p.evidence["origin"])), None)
            existing = next((r for r in rules if is_same(r.origin)), None)
            if item.rule is None:
                result.result = "unsupported"
            else:
                logic = item.rule.logic
                result.query = getattr(logic, "query", "")
                result.similar = similar(item.rule, [r for r in rules if r is not existing])
                if existing is None:  # another file with exactly the same logic
                    existing = next((r for r in rules if r.logic == logic), None)
                if existing:
                    is_equal = existing.logic == logic and existing.severity == item.rule.severity
                    result.result = "same" if is_equal else "update"
            if open_one:
                result.proposal_id = open_one.id
                if open_one.evidence["origin"].get("sha256") == digest:
                    result.result = "same" if item.rule else "unsupported"
                    continue
            if dry_run or result.result == "same":
                continue
            if open_one:  # a newer revision takes the place of the one that waits
                self._decide(open_one.id, "rejected", actor, "A newer revision was imported.")
            evidence = {
                "origin": item.origin,
                "problems": item.problems,
                "warnings": item.warnings,
                "needs": item.needs,
                "similar": result.similar,
            }
            proposed = item.rule
            if proposed and existing:
                proposed = _keep_own(existing, proposed)
            elif proposed:
                proposed = _free_name(proposed, {r.name.lower() for r in rules})
            comparison = None
            if proposed:
                try:
                    comparison = self.compare(
                        existing, proposed, rule_id=existing.id if existing else None
                    )
                except AppError as exc:
                    evidence["warnings"] = [*item.warnings, f"Not compared: {exc.message}"]
            made = self._insert(
                "import", item.title, f"Imported from {file_name or 'a Sigma rule'}", proposed,
                existing, evidence, actor, comparison,
            )  # fmt: skip
            result.proposal_id = made.id
        return results

    # --- deciding ----------------------------------------------------------------------------

    def _open(self, number: UUID) -> Proposal:
        found = self.get(number)
        if found.status not in ("open", "trial"):
            raise ConflictError("Somebody has decided about this already.")
        return found

    def again(self, number: UUID, hours: int) -> Proposal:
        """Compare once more, with the rule as it is now."""
        found = self._open(number)
        if not found.proposed:
            raise BadRequestError("This rule cannot be used: " + " ".join(found.problems))
        rule = self.rules.get(found.rule_id) if found.rule_id else None
        comparison = self.compare(rule, RuleInput(**found.proposed), hours, found.rule_id)
        self.pg.run(
            "UPDATE rule_proposals SET comparison = %s, base = %s WHERE id = %s",
            [json.dumps(comparison), json.dumps(plain(rule)) if rule else None, number],
        )
        return self.get(number)

    def trial(self, number: UUID, days: int, actor: str) -> Proposal:
        """The proposed rule runs, and its matches are only written down here."""
        found = self._open(number)
        if not found.proposed:
            raise BadRequestError("This rule cannot be used: " + " ".join(found.problems))
        self._other_person(found, actor)
        self.pg.run(
            "UPDATE rule_proposals SET status = 'trial', trial_until = now() + make_interval("
            "days => %s), trial_from = now(), trial_hits = '[]' WHERE id = %s", [days, number],
        )  # fmt: skip
        return self.get(number)

    def run_trials(self, now: datetime | None = None) -> int:
        now = now or datetime.now(UTC)
        rows = self.pg.all(
            "SELECT id, proposed, trial_from, trial_until, trial_hits FROM rule_proposals "
            "WHERE status = 'trial' AND trial_from < trial_until"
        )
        for row in rows:
            end = min(now, row["trial_until"])
            # Late events, as for rules that are on.
            back = timedelta(seconds=self.engine.settings.detection_lateness_seconds)
            episodes, _ = self._episodes(
                RuleInput(**row["proposed"]), row["trial_from"] - back, end
            )
            hits = {(h["group"], h["first_seen"]): h for h in row["trial_hits"]}
            for episode in episodes:
                hit = _hit(episode)
                hits.setdefault((hit["group"], hit["first_seen"]), hit)
            kept = sorted(hits.values(), key=lambda h: h["last_seen"])[-KEEP_HITS:]
            self.pg.run(
                "UPDATE rule_proposals SET trial_from = %s, trial_hits = %s "
                "WHERE id = %s AND status = 'trial'", [end, json.dumps(kept), row["id"]],
            )  # fmt: skip
        return len(rows)

    def approve(
        self, number: UUID, actor: str, note: str = "", *, accept_lost: bool = False
    ) -> Proposal:
        found = self._open(number)
        if not found.proposed:
            raise BadRequestError("This rule cannot be used: " + " ".join(found.problems))
        self._other_person(found, actor)
        if (lost := (found.comparison or {}).get("lost_confirmed")) and not accept_lost:
            raise ConflictError(
                f"The proposed rule misses {len(lost)} alerts that people confirmed as real, such "
                f"as {lost[0]['title']}. Look at them, and accept that explicitly."
            )
        proposed = RuleInput(**found.proposed)
        if found.kind == "import":
            proposed.is_enabled = True
        if found.rule_id:
            if plain(self.rules.get(found.rule_id)) != found.base:
                raise ConflictError("The rule was changed since. Compare again first.")
            rule = self.rules.update(found.rule_id, proposed, actor)
        else:
            rule = self.rules.create(proposed, actor)
        self.pg.run("UPDATE rule_proposals SET rule_id = %s, proposed = %s WHERE id = %s",
                    [rule.id, json.dumps(plain(rule)), number])  # fmt: skip
        return self._decide(number, "approved", actor, note)

    def reject(self, number: UUID, actor: str, note: str) -> Proposal:
        self._open(number)
        return self._decide(number, "rejected", actor, note)

    def roll_back(self, number: UUID, actor: str, note: str) -> Proposal:
        """Exactly the rule from before. A rule that is new is turned off, and stays."""
        found = self.get(number)
        if found.status != "approved" or not found.rule_id:
            raise ConflictError("Only an approved proposal can be taken back.")
        rule = self.rules.get(found.rule_id)
        if plain(rule) != found.proposed:
            raise ConflictError("The rule was changed after this. Its history has every version.")
        before = RuleInput(**found.base) if found.base else RuleInput(
            **{**found.proposed, "is_enabled": False})  # fmt: skip
        self.rules.update(found.rule_id, before, actor)
        return self._decide(number, "rolled_back", actor, note)

    @staticmethod
    def _other_person(found: Proposal, actor: str) -> None:
        if found.created_by == actor:
            raise ForbiddenError("Somebody other than the author has to approve a proposal.")

    def _decide(self, number: UUID, status: Status, actor: str, note: str) -> Proposal:
        self.pg.run(
            "UPDATE rule_proposals SET status = %s, decided_by = %s, decided_at = now(), "
            "decision = %s WHERE id = %s", [status, actor, note[:2000], number],
        )  # fmt: skip
        return self.get(number)

    # --- learning from what people decided ---------------------------------------------------

    def suggest(self) -> list[Proposal]:
        """Exceptions for what was harmless several times. It only proposes them."""
        since = datetime.now(UTC) - timedelta(days=DAYS)
        harmless = self.alerts.closed_as("false_positive", since)
        confirmed = self._confirmed()
        by_rule: dict[UUID, list[Alert]] = defaultdict(list)
        for alert in harmless:
            by_rule[alert.rule_id].append(alert)
        rules = {r.id: r for r in self.rules.all()}
        asked = {
            (p.rule_id, p.evidence.get("query")) for p in self.all()
            if p.kind == "tuning" and p.created_at > since
        }  # fmt: skip
        made = []
        for rule_id, alerts in by_rule.items():
            rule = rules.get(rule_id)
            if rule is None or not rule.is_enabled or len(alerts) < MIN_ALERTS:
                continue
            for query, group in _patterns(alerts):
                if (rule_id, query) in asked or any(e.query == query for e in rule.exceptions):
                    continue
                proposal = self._tuning(rule, query, group, len(alerts), confirmed)
                if proposal:
                    made.append(proposal)
        return made

    def _tuning(
        self, rule: Rule, query: str, alerts: list[Alert], of: int, confirmed: list[Alert]
    ) -> Proposal | None:
        owner = Counter(a.assignee for a in alerts if a.assignee).most_common(1)
        exception = RuleException(
            query=query, owner=owner[0][0] if owner else rule.updated_by,
            reason=f"{len(alerts)} alerts in {DAYS} days were closed as harmless.",
            expires=date.today() + timedelta(days=EXCEPTION_DAYS),
        )  # fmt: skip
        data = RuleInput(**plain(rule))
        try:
            proposed = RuleInput(**{**plain(rule), "exceptions": [
                *(e.model_dump() for e in data.exceptions), exception.model_dump()]})  # fmt: skip
        except ValueError:
            return None  # too many exceptions: this rule needs a person
        comparison = self.compare(rule, proposed, DAYS * 24, rule.id)
        same = [
            a
            for a in confirmed
            if a.rule_id == rule.id
            and all(v in a.entities.get(n, [getattr(a, n, "")]) for n, v in _values(query))
        ]
        evidence = {
            "query": query, "alerts": [{"id": str(a.id), "title": a.title} for a in alerts[:20]],
            "harmless": len(alerts), "harmless_of_rule": of, "expires": str(exception.expires),
            "confirmed_with_the_same_values": [str(a.id) for a in same],
            "other_explanations": [
                "The account or computer could be taken over later. The exception would hide that.",
                "The program or schedule behind it can be corrected instead.",
            ],
            "enough_data": len(alerts) >= 2 * MIN_ALERTS,
        }  # fmt: skip
        reason = (
            f"{len(alerts)} of {of} harmless alerts of this rule are about {query}. The "
            f"exception would end on {exception.expires}. The rule: {in_words(rule.logic)}"
        )
        return self._insert("tuning", f"Exception for {rule.name}", reason, proposed, rule,
                            evidence, "OriSOC", comparison)  # fmt: skip


def _same(a: Episode, b: Episode) -> bool:
    return a.key == b.key and a.first <= b.last and b.first <= a.last


def _hit(episode: Episode) -> dict[str, Any]:
    return {"group": SEPARATOR.join(episode.key), "first_seen": episode.first.isoformat(),
            "last_seen": episode.last.isoformat(), "query": episode.evidence[0][1]}  # fmt: skip


def _patterns(alerts: list[Alert]) -> list[tuple[str, list[Alert]]]:
    """The narrowest values that at least three of these alerts share: two before one."""
    found: list[tuple[str, list[Alert]]] = []
    left = list(alerts)
    for names in (("user", "host"), ("user", "src_ip"), ("host", "src_ip"),
                  ("user",), ("host",), ("src_ip",)):  # fmt: skip
        groups: dict[tuple[str, ...], list[Alert]] = defaultdict(list)
        for alert in left:
            values = tuple(getattr(alert, n) for n in names)
            if all(values):
                groups[values].append(alert)
        for values, members in groups.items():
            if len(members) >= MIN_ALERTS:
                pairs = zip(names, values, strict=True)
                found.append((" ".join(field_query(n, v) for n, v in pairs), members))
                ids = {a.id for a in members}
                left = [a for a in left if a.id not in ids]
    return found


def _values(query: str) -> list[tuple[str, str]]:
    return [(t.field, t.values[0]) for t in simple_terms(parse_query(query))]


def _terms(rule: RuleInput) -> set[tuple[str, str]]:
    logic = rule.logic
    queries = [s.query for s in logic.steps] if logic.type == "sequence" else [logic.query]
    return {
        (t.field, v.lower().strip("*"))
        for q in queries
        for t in simple_terms(parse_query(q))
        if not t.negate and t.field not in ("source_type", "category", "action")
        for v in t.values
    }


def similar(rule: RuleInput, others: list[Rule]) -> list[str]:
    """Rules that share most of what they look for."""
    mine = _terms(rule)
    if not mine:
        return []
    found = []
    for other in others:
        theirs = _terms(other)
        share = len(mine & theirs) / len(mine | theirs) if theirs else 0
        if share >= 0.3:
            found.append((share, f"{other.code} {other.name}".strip()))
    return [name for _, name in sorted(found, reverse=True)[:5]]


def _keep_own(existing: Rule, proposed: RuleInput) -> RuleInput:
    """What people here decided about the rule stays, only its content becomes newer."""
    return proposed.model_copy(update={
        "name": existing.name, "is_enabled": existing.is_enabled, "code": existing.code,
        "exceptions": existing.exceptions, "evaluation": existing.evaluation,
        "suppress_minutes": existing.suppress_minutes,
    })  # fmt: skip


def _free_name(proposed: RuleInput, taken: set[str]) -> RuleInput:
    name, number = proposed.name, 2
    while name.lower() in taken:
        name = f"{proposed.name[:110]} ({number})"
        number += 1
    return proposed.model_copy(update={"name": name})
