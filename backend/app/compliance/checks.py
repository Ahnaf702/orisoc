"""One measurement for each automated control.

A check looks at what OriSOC itself recorded and says how many items there are, how many are in
order, and which are not. When the data for an answer is missing, the answer is unknown and never
passed. Numbers that clauses have conditions about are in `values`.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from app.core.errors import AppError
from app.siem.casework import on_duty

if TYPE_CHECKING:
    from app.compliance.measure import Measured

State = Literal["passed", "failed", "partial", "unknown"]
MAX_SHOWN = 50


@dataclass
class Scope:
    """Empty: everything. Otherwise only these log sources."""

    name: str = ""
    sources: list[str] = field(default_factory=list)

    def has(self, source: str) -> bool:
        return not self.sources or source in self.sources


@dataclass
class Answer:
    population: int | None  # nothing: the data is missing
    passed: int = 0
    failing: list[dict[str, str]] = field(default_factory=list)
    summary: str = ""
    values: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, str]] = field(default_factory=list)
    only_part: bool = False  # right as far as it goes, and something is missing

    def state(self, target: float) -> State:
        """Nothing that was looked at is no failure, and it is no pass either, unless the check says so."""
        if self.population is None:
            return "unknown"
        if self.population == 0:
            return "partial" if self.only_part else "passed"
        share = 100 * self.passed / self.population
        needed = self.passed >= target if target == 1 else share >= target
        if not needed:
            return "failed"
        return "partial" if self.only_part else "passed"


Check = Callable[["Measured", Scope, datetime], Answer]
CHECKS: dict[str, Check] = {}


def check(work: Check) -> Check:
    CHECKS[work.__name__] = work
    return work


def _count(items: list[Any], good: Callable[[Any], bool], name: Callable[[Any], str],
           why: Callable[[Any], str]) -> Answer:  # fmt: skip
    bad = [i for i in items if not good(i)]
    return Answer(len(items), len(items) - len(bad),
                  [{"item": name(i), "why": why(i)} for i in bad[:MAX_SHOWN]])  # fmt: skip


def _missing(why: str) -> Answer:
    return Answer(None, summary=why)


def _search(text: str) -> dict[str, str]:
    return {"kind": "search", "text": text}


# --- logs --------------------------------------------------------------------------------------------


def _received(m: "Measured", hours: int, now: datetime) -> dict[str, tuple[int, int]]:
    rows = m.db.query(
        f"SELECT source_name, sum(events), sum(unparsed) FROM {m.db.analytics}.source_activity "
        "WHERE hour >= toStartOfHour({a:DateTime}) GROUP BY source_name",
        {"a": now - timedelta(hours=hours)}, account="rw").rows  # fmt: skip
    return {r[0]: (int(r[1]), int(r[2])) for r in rows}


@check
def sources_complete(m: "Measured", scope: Scope, now: datetime) -> Answer:
    sources = [s for s in m.sources.all() if s.is_enabled and scope.has(s.name)]
    if not sources:
        return _missing("No log source is set up, so there is nothing to compare.")
    found = _received(m, 24, now)

    def why(s: Any) -> str:
        events, unread = found.get(s.name, (0, 0))
        return (
            "sent nothing in the last day"
            if not events
            else f"none of {unread:,} records can be read"
        )

    answer = _count(sources, lambda s: found.get(s.name, (0, 0))[0] > found.get(s.name, (0, 0))[1],
                    lambda s: s.name, why)  # fmt: skip
    answer.summary = (
        f"{answer.passed} of {len(sources)} sources sent records that can be read in the last day."
    )
    answer.values = {"expected": len(sources), "observed": answer.passed}
    return answer


@check
def required_fields(m: "Measured", scope: Scope, now: datetime) -> Answer:
    found = {n for n, (events, _) in _received(m, 24, now).items() if events and scope.has(n)}
    if not found:
        return _missing("No source sent anything in the last day.")
    open_ = [
        p
        for p in m.quality.open()
        if p.kind in ("field", "unparsed", "mandatory") and p.source_name in found
    ]
    bad = {p.source_name: p for p in open_}
    answer = _count(sorted(found), lambda n: n not in bad, str, lambda n: bad[n].text)
    rules = sorted({r for p in open_ for r in m.affected(p)})
    answer.summary = f"{answer.passed} of {len(found)} sources fill the fields as before." + (
        f" {len(rules)} rules cannot find what they should: {', '.join(rules[:5])}." if rules else "")  # fmt: skip
    answer.values = {"rules_affected": rules[:100]}
    return answer


@check
def clocks(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.db.query(
        "SELECT source_name, count(), quantileExact(0.5)(dateDiff('second', timestamp, received_at)), "
        "countIf(timestamp > received_at + INTERVAL 2 MINUTE OR mapContains(fields, 'original_timestamp')), countIf(timestamp = received_at) "
        f"FROM {m.db.analytics}.security_events WHERE timestamp > {{a:DateTime}} AND received_at > {{a:DateTime}} "
        "GROUP BY source_name", {"a": now - timedelta(days=1)}, account="rw").rows  # fmt: skip
    rows = [r for r in rows if scope.has(r[0])]
    if not rows:
        return _missing("No events arrived in the last day.")
    answer = _count(rows, lambda r: abs(r[2]) <= 300 and r[3] * 100 <= r[1], lambda r: str(r[0]), lambda r: (
        f"{r[3]:,} events come from the future" if r[3] * 100 > r[1] else
        f"events arrive {r[2] // 60:,} minutes after their own time"))  # fmt: skip
    answer.summary = (
        f"The clocks of {answer.passed} of {len(rows)} sources fit, within five minutes."
    )
    answer.values = {"median_seconds": {r[0]: int(r[2]) for r in rows[:200]}}
    return answer


@check
def log_gaps(m: "Measured", scope: Scope, now: datetime) -> Answer:
    names = [s.name for s in m.sources.all() if s.is_enabled and scope.has(s.name)]
    if not names:
        return _missing("No log source is set up.")
    problems: dict[str, str] = {
        p.source_name: p.text for p in m.quality.open() if p.kind in ("silent", "volume")
    }
    for row in m.pg.all("SELECT source_name, business_date, status FROM reconciliations WHERE "
                        "business_date > %s AND status NOT IN ('complete', 'no_claim') AND explanation = ''",
                        [(now - timedelta(days=30)).date()]):  # fmt: skip
        problems.setdefault(row["source_name"], f"{row['business_date']} is not complete")
    answer = _count(names, lambda n: n not in problems, str, lambda n: problems[n])
    answer.summary = (
        f"{len(names) - answer.passed} of {len(names)} sources have a gap that nobody closed."
    )
    return answer


@check
def retention(m: "Measured", scope: Scope, now: datetime) -> Answer:
    sources = [s for s in m.sources.all() if s.is_enabled and scope.has(s.name)]
    if not sources:
        return _missing("No log source is set up.")
    needed = m.needed_days(scope)
    kept = {s.name: s.retention_days for s in sources}
    answer = _count(sources, lambda s: s.retention_days >= needed.get(s.name, 0), lambda s: s.name,
                    lambda s: f"kept {s.retention_days} days, and {needed[s.name]} are asked for")  # fmt: skip
    answer.only_part = not needed
    answer.summary = (
        f"{answer.passed} of {len(sources)} sources are kept as long as the approved obligations ask."
        if needed else "No approved obligation names a number of days, so there is nothing to compare with.")  # fmt: skip
    answer.values = {"retention_days": kept}
    return answer


@check
def archives(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all(
        "SELECT id::text AS id, subject, target, verified_at, verdict FROM evidence_archives"
    )
    if not rows:
        return _missing("Nothing was ever archived. The setting of an archive is no proof.")
    old = now - timedelta(days=92)
    answer = _count(
        rows, lambda r: r["verified_at"] and r["verified_at"] > old and r["verdict"] == "intact",
        lambda r: f"{r['subject']} at {r['target']}",
        lambda r: f"read back: {r['verdict']}" if r["verified_at"] and r["verified_at"] > old
        else "was not read back in the last three months")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} archives were read back and are right."
    return answer


@check
def alert_review(m: "Measured", scope: Scope, now: datetime) -> Answer:
    start = now - timedelta(days=30)
    rows = m.db.query(
        "SELECT toString(a.id), a.title, a.created_at, s.taken, a.severity FROM (SELECT id, title, created_at, severity "
        f"FROM {m.db.app}.alerts FINAL WHERE severity IN ('critical', 'high') AND created_at > {{a:DateTime}}) AS a LEFT JOIN "
        f"(SELECT alert_id, argMax(acknowledged_at, version) AS taken FROM {m.db.app}.alert_state GROUP BY alert_id) AS s "
        "ON s.alert_id = a.id LIMIT 200000", {"a": start}, account="rw").rows  # fmt: skip
    limit = m.review_hours(scope)
    hours = [
        ((r[3] if r[3] and r[3].year > 1971 else now) - r[2]).total_seconds() / 3600 for r in rows
    ]
    if not rows:
        return Answer(0, summary="There was no critical or high alert in the last 30 days.",
                      values={"review_hours": 0})  # fmt: skip
    pairs = list(zip(rows, hours, strict=True))
    answer = _count(
        pairs,
        lambda p: p[1] <= limit,
        lambda p: str(p[0][1]),
        lambda p: f"waited {p[1]:,.0f} hours",
    )
    ranked = sorted(hours)
    answer.summary = (
        f"{answer.passed} of {len(rows)} important alerts were taken within {limit} hours."
    )
    answer.values = {
        "review_hours": ranked[min(len(ranked) - 1, int(0.95 * len(ranked)))],
        "limit_hours": limit,
    }
    return answer


@check
def audit_log(m: "Measured", scope: Scope, now: datetime) -> Answer:
    if m.audit is None:
        return _missing("The audit log cannot be checked here.")
    found = m.audit.verify(since=now - timedelta(days=30))
    if not found["checkpoints"]:
        return _missing("There is no signed checkpoint yet. Checkpoints need CREDENTIALS_KEY.")
    bad = found["problems"]
    answer = Answer(found["checkpoints"], found["checkpoints"] - len({b["number"] for b in bad}),
                    [{"item": f"Checkpoint {b['number']}", "why": b["why"]} for b in bad[:MAX_SHOWN]])  # fmt: skip
    if now - found["last"] > timedelta(hours=2):
        answer.passed = min(answer.passed, answer.population - 1 if answer.population else 0)
        answer.failing.append(
            {
                "item": "Checkpoints",
                "why": f"the last one is from {found['last']:%Y-%m-%d %H:%M} UTC",
            }
        )
    answer.only_part = not found["has_receiver"] or found["not_copied"] > 0
    answer.summary = f"{answer.passed} of {answer.population} checkpoints are right." + (
        "" if found["has_receiver"] else " There is no independent receiver, so an administrator of the server could "
        "replace log and checkpoints together.")  # fmt: skip
    answer.values = {"missing_numbers": found["missing"], "not_copied": found["not_copied"]}
    return answer


# --- detection --------------------------------------------------------------------------------------


@check
def rules_live(m: "Measured", scope: Scope, now: datetime) -> Answer:
    states = [s for s in m.health.rule_states() if s.is_enabled]
    wanted = [s for s in states if s.is_fed or s.state == "live" or s.source_types]
    if not wanted:
        return _missing("No rule has logs that it can work on.")
    answer = _count(
        wanted, lambda s: s.state == "live", lambda s: s.code or s.name, lambda s: s.gap
    )
    answer.summary = (f"{answer.passed} of {len(wanted)} rules work on the logs of today. {len(states) - len(wanted)} more are on, "
                      "and their kind of log never came.")  # fmt: skip
    answer.values = {"enabled": len(states), "without_logs": len(states) - len(wanted)}
    return answer


@check
def coverage(m: "Measured", scope: Scope, now: datetime) -> Answer:
    states, named, live = m.health.rule_states(), set[str](), set[str]()
    for s in states:
        named |= set(s.mitre)
        live |= set(s.mitre) if s.state == "live" else set()
    if not live:
        return _missing("No rule is live, so no technique is covered.")
    gaps = sorted(named - live)
    return Answer(len(named), len(live), [{"item": t, "why": "no rule for it has its logs"} for t in gaps[:MAX_SHOWN]],
                  f"{len(live)} of {len(named)} techniques that the rules name can be found today.",
                  {"live": sorted(live)[:400]})  # fmt: skip


@check
def noise(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.db.query(
        "SELECT a.rule_name, countIf(s.now = 'false_positive') AS f, countIf(s.now IN ('false_positive', 'resolved')) AS n "
        f"FROM {m.db.app}.alerts AS a FINAL INNER JOIN (SELECT alert_id, argMax(status, version) AS now FROM {m.db.app}.alert_state "
        "GROUP BY alert_id) AS s ON s.alert_id = a.id WHERE a.created_at > {a:DateTime} GROUP BY a.rule_name HAVING n >= 10",
        {"a": now - timedelta(days=30)}, account="rw").rows  # fmt: skip
    if not rows:
        return _missing("No rule has ten judged alerts in 30 days, so a share would mean nothing.")
    answer = _count(
        rows,
        lambda r: r[1] / r[2] < 0.8,
        lambda r: str(r[0]),
        lambda r: f"{r[1]} of {r[2]} were false",
    )
    answer.summary = f"{answer.passed} of {len(rows)} rules with enough judged alerts are below 80 percent false positives."
    return answer


@check
def intel_fresh(m: "Measured", scope: Scope, now: datetime) -> Answer:
    row = m.db.query(
        "SELECT count(), countIf(updated_at > {a:DateTime}) FROM "
        f"{m.db.app}.indicators FINAL WHERE NOT is_deleted AND (valid_until IS NULL OR valid_until > {{n:DateTime}})",
        {"a": now - timedelta(days=30), "n": now}, account="rw").rows[0]  # fmt: skip
    if not row[0]:
        return _missing("There are no indicators.")
    return Answer(int(row[0]), int(row[1]), [] if row[1] else [{"item": "Indicators", "why": "none is newer than 30 days"}],
                  f"{row[1]:,} of {row[0]:,} valid indicators were updated in the last 30 days.")  # fmt: skip


# --- people ----------------------------------------------------------------------------------------

STRONG = {"users:manage", "response:approve", "detections:write", "sources:write", "ai:manage", "audit:read",
          "compliance:approve", "reports:approve"}  # fmt: skip
# Nobody should have both of a pair.
PAIRS: list[tuple[str, str]] = [
    ("response:request", "response:approve"), ("detections:write", "audit:evidence"),
    ("users:manage", "audit:evidence"), ("compliance:write", "compliance:approve"),
    ("reports:author", "reports:approve"), ("sources:write", "audit:evidence"),
]  # fmt: skip


@check
def second_factor(m: "Measured", scope: Scope, now: datetime) -> Answer:
    people = [u for u in m.people() if u.is_active and STRONG & m.rights(u.role)]
    if not people:
        return _missing("There is no privileged account.")
    have = {r["id"] for r in m.pg.all(
        "SELECT user_id::text AS id FROM user_factors WHERE confirmed_at IS NOT NULL "
        "UNION SELECT user_id::text FROM passkeys")}  # fmt: skip
    policy = m.pg.one("SELECT settings FROM auth_policy")
    only_provider = bool(policy and policy["settings"].get("passwords") == "emergency")
    linked = (
        {r["id"] for r in m.pg.all("SELECT user_id::text AS id FROM user_identities")}
        if only_provider
        else set()
    )
    answer = _count(
        people, lambda u: str(u.id) in have | linked, lambda u: u.email, lambda u: "only a password"
    )
    answer.summary = (
        f"{answer.passed} of {len(people)} privileged accounts of OriSOC have more than a password."
    )
    return answer


@check
def idle_accounts(m: "Measured", scope: Scope, now: datetime) -> Answer:
    people = [u for u in m.people() if u.is_active]
    if not people:
        return _missing("There are no accounts.")
    seen = {r["id"]: r["at"] for r in m.pg.all(
        "SELECT user_id::text AS id, max(last_seen) AS at FROM sessions GROUP BY user_id")}  # fmt: skip
    days = {
        u.email: (now - max(filter(None, (seen.get(str(u.id)), u.created_at)))).days for u in people
    }
    answer = _count(
        people,
        lambda u: days[u.email] <= 90,
        lambda u: u.email,
        lambda u: f"no sign-in for {days[u.email]} days",
    )
    answer.summary = (
        f"{len(people) - answer.passed} of {len(people)} active accounts were not used for 90 days."
    )
    answer.values = {"idle_days": max(days.values())}
    return answer


@check
def access_reviews(m: "Measured", scope: Scope, now: datetime) -> Answer:
    row = m.pg.one("SELECT max(r.closed_at) AS at, (SELECT count(*) FROM access_reviews WHERE closed_at IS NULL AND due_at < %s) "
                   "AS late FROM access_reviews r WHERE r.closed_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM access_review_items i "
                   "WHERE i.review_id = r.id AND i.decision = '')", [now])  # fmt: skip
    if row is None or row["at"] is None:
        return Answer(
            1,
            0,
            [{"item": "Access review", "why": "no review was ever finished"}],
            "No review was ever finished.",
        )
    days = (now - row["at"]).days
    good = days <= 365 and not row["late"]
    return Answer(1, int(good), [] if good else [{"item": "Access review", "why": f"{row['late']} are late" if row["late"]
                  else f"the last one is {days} days old"}], f"The last complete review ended {days} days ago.",
                  {"evidence_age_days": days})  # fmt: skip


@check
def elevations(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT email, ticket, ends_at, reviewed_at FROM elevations WHERE status IN ('ended', 'expired') "
                    "AND decided_at > %s", [now - timedelta(days=90)])  # fmt: skip
    if not rows:
        return Answer(0, summary="Nobody had more rights for a time in the last 90 days.")
    answer = _count(rows, lambda r: r["reviewed_at"] or now - r["ends_at"] < timedelta(days=7), lambda r: f"{r['email']}, {r['ticket']}",
                    lambda r: "nobody looked at what was done")  # fmt: skip
    answer.summary = (
        f"{answer.passed} of {len(rows)} uses of more rights were looked at, or ended this week."
    )
    return answer


@check
def duties_separated(m: "Measured", scope: Scope, now: datetime) -> Answer:
    people = [u for u in m.people() if u.is_active]
    admins = [u for u in people if u.role == "admin"]
    roles = {n: r for n, r in m.own_roles().items() if any(u.role == n for u in people)}
    bad = [
        {"item": f"Role {n}", "why": f"has {a} and {b}"}
        for n, r in roles.items()
        for a, b in PAIRS
        if {a, b} <= r
    ]
    if len(admins) > 5:
        bad.append({"item": "Administrators", "why": f"{len(admins)} people can do everything"})
    count = len(roles) + 1
    return Answer(count, max(0, count - len(bad)), bad[:MAX_SHOWN],
                  f"{len(roles)} own roles are used, and {len(admins)} people are administrators, who have all rights. OriSOC still asks "
                  "for a second person where it matters.", {"administrators": len(admins)})  # fmt: skip


@check
def lockout(m: "Measured", scope: Scope, now: datetime) -> Answer:
    row = m.db.query(f"SELECT count() FROM {m.db.app}.audit_log WHERE action = 'auth.login' AND outcome != 'success' "
                     "AND ts > {a:DateTime}", {"a": now - timedelta(days=30)}, account="rw").rows[0]  # fmt: skip
    return Answer(
        1,
        1,
        [],
        f"The limit on failed sign-ins is always on in OriSOC. {row[0]:,} sign-ins were refused in 30 days.",
    )


# --- incidents -------------------------------------------------------------------------------------


@check
def service_levels(m: "Measured", scope: Scope, now: datetime) -> Answer:
    if not m.service_levels.levels().is_enabled:
        return _missing("No times were agreed: service levels are off.")
    report = m.service_levels.report(now - timedelta(days=30), now)
    done = sum(r["in_time"] for r in report["rows"])
    late, missing = (
        sum(r["late"] for r in report["rows"]),
        sum(r["missing"] for r in report["rows"]),
    )
    if not done + late + missing:
        return Answer(0, summary="No step of a case with a target was due in the last 30 days.")
    answer = Answer(done + late + missing, done, [
        {"item": f"#{c['number']}", "why": f"{c['step']}: {c['minutes']} minutes, {c['target']} were agreed"}
        for c in report["late"][:MAX_SHOWN]], f"{done} steps were in time, {late} were late, and {missing} were never written down.")  # fmt: skip
    answer.values = {"missing": missing}
    return answer


@check
def closure_quality(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all(
        "SELECT number, resolution, closing_note FROM cases WHERE closed_at > %s",
        [now - timedelta(days=30)],
    )
    if not rows:
        return Answer(0, summary="No case was closed in the last 30 days.")
    answer = _count(rows, lambda r: r["resolution"] and len(r["closing_note"].strip()) >= 20, lambda r: f"#{r['number']}",
                    lambda r: "the closing note says almost nothing")  # fmt: skip
    answer.summary = (
        f"{answer.passed} of {len(rows)} closed cases have a result and a note that says something."
    )
    return answer


@check
def duties_met(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT d.*, c.number AS case_number FROM notification_duties d JOIN cases c ON c.id = d.case_id WHERE d.created_at > %s",
                    [now - timedelta(days=366)])  # fmt: skip
    if not rows:
        return Answer(0, summary="No duty to tell an authority was opened in the last year.")

    def good(r: dict[str, Any]) -> bool:
        if r["status"] == "not_needed":
            return bool(r["assessed_by"])
        if r["status"] == "sent":
            return bool(r["sent_at"] and r["sent_at"] <= r["deadline"] and r["receipt"])
        return bool(r["deadline"] > now)

    answer = _count(rows, good, lambda r: f"Case #{r['case_number']}, {r['recipient']}, {r['stage']}", lambda r: (
        "was sent late" if r["sent_at"] else f"the deadline was {r['deadline']:%Y-%m-%d %H:%M} UTC, and there is no receipt"))  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} duties were decided, or sent in time with a receipt, or still have time."
    return answer


@check
def duty_roster(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rosters = m.rosters()
    if not rosters:
        return _missing("There is no duty roster.")
    hours = [now + timedelta(hours=h) for h in range(7 * 24)]
    empty = [h for h in hours if not any(on_duty(r, h) for r in rosters)]
    return Answer(len(hours), len(hours) - len(empty), [{"item": f"{h:%a %Y-%m-%d %H}:00 UTC", "why": "nobody is on duty"}
                  for h in empty[:10]], f"{len(hours) - len(empty)} of the coming {len(hours)} hours have somebody on duty.")  # fmt: skip


# --- systems ---------------------------------------------------------------------------------------


@check
def vulnerabilities(m: "Measured", scope: Scope, now: datetime) -> Answer:
    known = m.pg.one("SELECT count(*) AS n FROM asset_vulnerabilities")
    if not known or not known["n"]:
        return _missing("OriSOC has no data about vulnerabilities.")
    rows = m.pg.all("SELECT a.name, v.cve, v.found_at FROM asset_vulnerabilities v JOIN assets a ON a.id = v.asset_id WHERE "
                    "v.status = 'open' AND (v.cvss >= 9 OR v.exploited)")  # fmt: skip
    ages = {(r["name"], r["cve"]): (now - r["found_at"]).days for r in rows}
    if not rows:
        return Answer(0, summary="No serious vulnerability is open.", values={"fix_days": 0})
    answer = _count(rows, lambda r: ages[r["name"], r["cve"]] <= 30, lambda r: f"{r['name']}, {r['cve']}",
                    lambda r: f"open for {ages[r['name'], r['cve']]} days")  # fmt: skip
    answer.summary = f"{len(rows) - answer.passed} of {len(rows)} serious vulnerabilities are open for more than 30 days."
    answer.values = {"fix_days": max(ages.values())}
    return answer


@check
def assets_owned(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT name, owner, is_confirmed FROM assets WHERE criticality >= 3")
    if not rows:
        return _missing("No asset is marked as important.")
    answer = _count(rows, lambda r: r["owner"] and r["is_confirmed"], lambda r: r["name"],
                    lambda r: "has no owner" if not r["owner"] else "nobody confirmed it")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} important assets have an owner."
    return answer


@check
def rule_changes(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.db.query(
        f"SELECT actor_email, action, resource, ts FROM {m.db.app}.audit_log WHERE outcome = 'success' AND ts > {{a:DateTime}} "
        "AND action IN ('detection.create', 'detection.update', 'detection.delete', 'proposal.approve', 'proposal.roll_back')",
        {"a": now - timedelta(days=30)}, account="rw").rows  # fmt: skip
    if not rows:
        return Answer(0, summary="No rule was changed in the last 30 days.")
    answer = _count(rows, lambda r: r[1].startswith("proposal."), lambda r: f"{r[2]}, {r[3]:%Y-%m-%d %H:%M}",
                    lambda r: f"{r[0]} changed it alone")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} changes of rules came from a proposal that a second person approved."
    return answer


@check
def drift(m: "Measured", scope: Scope, now: datetime) -> Answer:
    found = m.differences()
    if found is None:
        return _missing("Nobody accepted the present settings yet, so a change cannot be seen.")
    if not found:
        return Answer(1, 1, [], "No setting changed since somebody accepted them.")
    return Answer(len(found), 0, [{"item": f"{d['part']}: {d['item']}", "why": d["change"]} for d in found[:MAX_SHOWN]],
                  f"{len(found)} settings changed since somebody accepted them.")  # fmt: skip


@check
def canary(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT sent_at, found_at, problem FROM canary_runs WHERE sent_at > %s AND sent_at < %s",
                    [now - timedelta(days=1), now - timedelta(minutes=15)])  # fmt: skip
    if not rows:
        return _missing("The test event is off, or none was sent in the last day.")
    answer = _count(rows, lambda r: r["found_at"] is not None, lambda r: f"{r['sent_at']:%H:%M} UTC",
                    lambda r: r["problem"] or "was never found")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} test events went through every stage."
    return answer


@check
def capacity(m: "Measured", scope: Scope, now: datetime) -> Answer:
    found = m.forecast()
    if found.get("state") == "unknown":
        return _missing(str(found.get("why", "There is no forecast.")))
    days = found.get("earliest_days")
    good = days is None or days >= 30
    return Answer(1, int(good), [] if good else [{"item": "Disk", "why": f"can be full in {days} days"}],
                  "The stored data does not grow." if days is None else f"The disk lasts for {days} days or more.")  # fmt: skip


# --- evidence ----------------------------------------------------------------------------------------


@check
def holds(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT name, problem, copied_to FROM legal_holds WHERE status <> 'released'")
    if not rows:
        return Answer(0, summary="There is no active hold.")
    answer = _count(rows, lambda r: not r["problem"], lambda r: r["name"], lambda r: r["problem"])
    answer.summary = f"{answer.passed} of {len(rows)} holds are followed without a problem."
    return answer


@check
def custody(m: "Measured", scope: Scope, now: datetime) -> Answer:
    good, count, broken = m.custody.verify()
    actions = m.response.verify()
    bad = [] if good else [{"item": "Chain of custody", "why": f"is broken at entry {broken}"}]
    if not actions.is_intact:
        bad.append(
            {
                "item": "Steps of response actions",
                "why": f"the chain is broken at entry {actions.broken_at}",
            }
        )
    return Answer(
        2,
        2 - len(bad),
        bad,
        f"{count:,} entries of the chain of custody and {actions.entries:,} steps of actions were counted again.",
    )


# --- payments ----------------------------------------------------------------------------------------


def _luhn(digits: str) -> bool:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


@check
def card_numbers(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.db.query(
        "SELECT source_name, toString(event_id), extractAll(concat(message, ' ', raw, ' ', toString(fields)), "
        "'(?:^|[^0-9.])([3-6][0-9]{12,18})(?:[^0-9]|$)') AS found FROM "
        f"{m.db.analytics}.security_events WHERE timestamp > {{a:DateTime}} ORDER BY cityHash64(event_id) LIMIT 50000",
        {"a": now - timedelta(days=1)}, account="rw").rows  # fmt: skip
    rows = [r for r in rows if scope.has(r[0])]
    if not rows:
        return _missing("No events arrived in the last day.")
    # The name of the event is enough: the number itself is never shown or stored again.
    answer = _count(rows, lambda r: not any(_luhn(n) for n in r[2]), lambda r: f"{r[0]}, event {r[1]}",
                    lambda r: "has a number that looks like a card number")  # fmt: skip
    answer.summary = f"{len(rows) - answer.passed} of {len(rows):,} events of the sample have a number that looks like a card number."
    return answer


@check
def payments_complete(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = [r for r in m.pg.all("SELECT source_name, business_date, batch, status, explanation FROM reconciliations WHERE "
                                "business_date > %s AND status <> 'open'", [(now - timedelta(days=30)).date()])
            if scope.has(r["source_name"])]  # fmt: skip
    if not rows:
        return _missing("No payment source is compared with its own numbers.")
    answer = _count(rows, lambda r: r["status"] == "complete" or r["explanation"], lambda r: f"{r['source_name']}, {r['business_date']}",
                    lambda r: r["status"].replace("_", " "))  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} business days are complete or explained."
    return answer


@check
def maker_checker(m: "Measured", scope: Scope, now: datetime) -> Answer:
    row = m.db.query(f"SELECT count() FROM {m.db.analytics}.security_events WHERE timestamp > {{a:DateTime}} AND action IN "
                     "('payment_approved', 'payment_released')", {"a": now - timedelta(days=30)}, account="rw").rows[0]  # fmt: skip
    if not row[0]:
        return _missing("No approved payment was seen in the last 30 days.")
    rows = m.db.query(
        f"SELECT a.title, s.now, a.created_at FROM {m.db.app}.alerts AS a FINAL LEFT JOIN (SELECT alert_id, argMax(status, version) "
        f"AS now FROM {m.db.app}.alert_state GROUP BY alert_id) AS s ON s.alert_id = a.id WHERE a.created_at > {{a:DateTime}} AND "
        "a.rule_name ILIKE '%both steps of a payment%'", {"a": now - timedelta(days=30)}, account="rw").rows  # fmt: skip
    answer = _count(
        rows,
        lambda r: r[1] in ("resolved", "false_positive"),
        lambda r: str(r[0]),
        lambda r: "nobody judged it",
    )
    answer.summary = f"{row[0]:,} approvals were seen, and {len(rows)} alerts about one person in both roles. {answer.passed} were judged."
    return answer


@check
def referrals(m: "Measured", scope: Scope, now: datetime) -> Answer:
    """Only numbers: who may not read referrals learns nothing about them here."""
    rows = m.pg.all(
        "SELECT created_at, decided_at FROM referrals WHERE created_at > %s",
        [now - timedelta(days=90)],
    )
    if not rows:
        return Answer(0, summary="No referral was made in the last 90 days.")
    good = sum(1 for r in rows if (r["decided_at"] or now) - r["created_at"] <= timedelta(days=7))
    return Answer(len(rows), good, [{"item": "Referrals", "why": "a decision took more than 7 days"}] if good < len(rows) else [],
                  f"{good} of {len(rows)} referrals were decided within 7 days, or are younger.")  # fmt: skip


# --- privacy and suppliers ---------------------------------------------------------------------------


@check
def deletion(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.db.query(
        "SELECT source_name, countIf(timestamp < {n:DateTime} - toIntervalDay(retention_days + 3)), min(timestamp) FROM "
        f"{m.db.analytics}.security_events GROUP BY source_name", {"n": now}, account="rw").rows  # fmt: skip
    rows = [r for r in rows if scope.has(r[0])]
    if not rows:
        return _missing("There are no events.")
    answer = _count(
        rows,
        lambda r: not r[1],
        lambda r: str(r[0]),
        lambda r: f"{r[1]:,} events are older than they should be",
    )
    answer.summary = f"{answer.passed} of {len(rows)} sources have no event that should be gone. Backups and holds are not part of this."
    return answer


@check
def exports(m: "Measured", scope: Scope, now: datetime) -> Answer:
    policy = m.pg.one(
        "SELECT data FROM config_records WHERE kind = 'export_policy' AND name = 'default' AND status <> 'deleted'"
    )
    if not policy or not (policy["data"].get("records") or policy["data"].get("sources")):
        return Answer(
            1,
            0,
            [{"item": "Rule for exports", "why": "no export needs a second person"}],
            "No export needs a second person.",
        )
    rows = m.pg.all("SELECT requested_by, decided_by, status, requested_at FROM export_requests WHERE requested_at > %s AND "
                    "status IN ('approved', 'used')", [now - timedelta(days=30)])  # fmt: skip
    answer = _count(rows, lambda r: r["decided_by"] and r["decided_by"] != r["requested_by"], lambda r: r["requested_by"],
                    lambda r: "approved it alone")  # fmt: skip
    answer.summary = (
        f"The rule is on, and {len(rows)} exports were approved by somebody else in 30 days."
    )
    return answer


@check
def suppliers(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.companies()
    if not rows:
        return _missing("No company is entered under Assurance.")
    gaps = {r.name: r.data.gaps(now.date()) for r in rows}
    answer = _count(
        rows, lambda r: not gaps[r.name], lambda r: r.name, lambda r: " ".join(gaps[r.name])
    )
    answer.summary = (
        f"{answer.passed} of {len(rows)} companies were reviewed and have a valid report."
    )
    return answer


# --- automation and models -----------------------------------------------------------------------------


@check
def live_response(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT kind, target, requested_by, decided_by, status, result FROM response_actions WHERE mode = 'live' AND "
                    "requested_at > %s AND status NOT IN ('waiting', 'rejected')", [now - timedelta(days=90)])  # fmt: skip
    if not rows:
        return Answer(0, summary="No live action ran in the last 90 days.")
    answer = _count(rows, lambda r: r["decided_by"] and r["decided_by"] != r["requested_by"], lambda r: f"{r['kind']} {r['target']}",
                    lambda r: f"{r['requested_by']} asked and approved")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} live actions were approved by somebody else."
    return answer


@check
def models_approved(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = [p for p in m.models() if p.is_enabled and not p.is_local]
    if not rows:
        return Answer(0, summary="No hosted model is on.")
    answer = _count(rows, lambda p: p.approved_by and (not p.approved_until or p.approved_until > now), lambda p: p.name,
                    lambda p: "has no approval that is valid now, so it gets nothing")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} hosted models have a valid approval."
    return answer


@check
def model_egress(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all("SELECT l.provider, count(*) AS n, count(*) FILTER (WHERE l.outcome = 'ok') AS answered FROM ai_log l WHERE "
                    "NOT l.is_local AND l.ts > %s GROUP BY l.provider", [now - timedelta(days=30)])  # fmt: skip
    if not rows:
        return Answer(0, summary="Nothing was sent to a hosted model in the last 30 days.")
    good = {p.name for p in m.models() if p.approved_by or p.is_local}
    answer = _count(rows, lambda r: r["provider"] in good or not r["answered"], lambda r: r["provider"],
                    lambda r: f"{r['answered']} requests were answered, and there is no approval now")  # fmt: skip
    answer.summary = f"{sum(r['n'] for r in rows):,} requests were made, and {sum(r['n'] - r['answered'] for r in rows):,} were stopped or failed."
    return answer


@check
def drafts_decided(m: "Measured", scope: Scope, now: datetime) -> Answer:
    row = m.pg.one("SELECT count(*) AS n, count(*) FILTER (WHERE status <> 'open') AS d FROM ai_drafts WHERE created_at > %s",
                   [now - timedelta(days=30)])  # fmt: skip
    if not row or not row["n"]:
        return Answer(0, summary="The assistant wrote no draft in the last 30 days.")
    return Answer(
        row["n"], row["d"], [], f"A person decided about {row['d']} of {row['n']} drafts."
    )


@check
def key_age(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = [{"name": f"Signing key {r['id']}", "why": f"is {(now - r['created_at']).days} days old",
             "bad": (now - r["created_at"]).days > 365}
            for r in m.pg.all("SELECT id, created_at FROM signing_keys WHERE retired_at IS NULL")]  # fmt: skip
    rows += [{"name": f"Token {r['name']}", "why": "has no end" if not r["expires_at"] else "has no owner",
              "bad": not r["expires_at"] or not r["owner"]}
             for r in m.pg.all("SELECT name, expires_at, owner FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR "
                               "expires_at > %s)", [now])]  # fmt: skip
    if not rows:
        return Answer(0, summary="There is no signing key and no token.")
    answer = _count(rows, lambda r: not r["bad"], lambda r: str(r["name"]), lambda r: str(r["why"]))
    answer.summary = (
        f"{answer.passed} of {len(rows)} keys and tokens are young enough and have an owner."
    )
    return answer


@check
def documents(m: "Measured", scope: Scope, now: datetime) -> Answer:
    rows = m.pg.all(
        "SELECT title, status, approved_by, valid_until FROM documents WHERE status <> 'withdrawn'"
    )
    if not rows:
        return _missing("There are no documents under Knowledge.")
    today = now.date()

    def late(r: dict[str, Any]) -> bool:
        until = r["valid_until"]
        return bool(until and (until.date() if isinstance(until, datetime) else until) < today)

    answer = _count(rows, lambda r: r["approved_by"] and not late(r), lambda r: r["title"],
                    lambda r: "is out of date" if late(r) else "nobody approved it")  # fmt: skip
    answer.summary = f"{answer.passed} of {len(rows)} documents are approved and in date."
    return answer


@check
def audits_done(m: "Measured", scope: Scope, now: datetime) -> Answer:
    row = m.pg.one("SELECT count(*) AS n FROM config_records WHERE kind = 'audit' AND status = 'closed' AND updated_at > %s",
                   [now - timedelta(days=365)])  # fmt: skip
    count = row["n"] if row else 0
    return Answer(1, int(count > 0), [] if count else [{"item": "Audit", "why": "none was closed in the last year"}],
                  f"{count} audits were closed in the last year.")  # fmt: skip


NOT_RUN = "The check could not run"


def run(name: str, m: "Measured", scope: Scope, now: datetime | None = None) -> Answer:
    """A check that fails to run is an unknown state, and never stops the others."""
    try:
        return CHECKS[name](m, scope, now or datetime.now(UTC))
    except AppError as exc:
        return _missing(f"{NOT_RUN}: {exc.message}")


__all__ = ["CHECKS", "Answer", "Scope", "run"]
