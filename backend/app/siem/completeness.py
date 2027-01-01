"""Whether every record of a payment system arrived, and not only whether enough did.

Volume says little: a day can look normal and still miss a hundred payments. So a source says what
it has sent, as the total of a batch or as numbers in a row, and OriSOC compares:

* numbers that are missing between the first and the last one,
* the number of records and the sum of a batch against what the source states,
* records that came twice, late, out of order, or with a wrong clock,
* fields that a payment must have and that stop coming.

What a source states comes from its own closing event (batch.closed, day.closed), from the header
of a payment message, or through the API. Without a statement the result says so, and is never
"complete".
"""

import json
from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from typing import Any, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.clickhouse import Database
from app.core.errors import BadRequestError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Store
from app.siem.delivery import DeliveryService
from app.siem.detections import Rule, RuleService, required_fields
from app.siem.query import is_source_field, parse_query, simple_terms

Status = Literal["complete", "open", "mismatch", "no_claim"]
DAYS = 3  # that are checked again, because records and statements can be late
MAX_GAPS = 200
MIN_EVENTS = 20


class CompletenessPlan(BaseModel):
    """What to expect from one log source."""

    model_config = ConfigDict(extra="forbid")
    timezone: str = "UTC"
    cutoff: str = Field(default="23:59", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    grace_minutes: int = Field(default=60, ge=0, le=2880)  # after the cutoff, for what is late
    has_sequence: bool = True
    has_statement: bool = True  # the source states totals
    owner: str = Field(default="", max_length=254)  # who is told
    mandatory: list[str] = Field(default_factory=lambda: ["fields.transaction"], max_length=20)
    late_minutes: int = Field(default=60, ge=1, le=2880)
    clock_seconds: int = Field(default=300, ge=1, le=86_400)

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("is not a time zone such as Asia/Dhaka") from exc
        return value

    @field_validator("mandatory")
    @classmethod
    def _names(cls, values: list[str]) -> list[str]:
        if wrong := [v for v in values if not is_source_field(v)]:
            raise ValueError(f"{wrong[0]}: write it as fields.transaction")
        return values


class PlanInput(CompletenessPlan):
    source: str = Field(min_length=1, max_length=120)


class Claim(BaseModel):
    """What a source states to have sent."""

    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=120)
    business_date: date
    batch: str = Field(default="", max_length=120)
    records: int | None = Field(default=None, ge=0)
    amount_minor: Decimal | None = None
    currency: str = Field(default="", max_length=3)
    first_number: int | None = Field(default=None, ge=0)
    last_number: int | None = Field(default=None, ge=0)


def judge(figures: dict[str, Any], claim: Claim | None, plan: CompletenessPlan, *, is_over: bool
          ) -> tuple[Status, list[str]]:  # fmt: skip
    """The result and what is wrong. Before the end of the day a difference can still close."""
    wrong = []
    if plan.has_sequence and figures["missing"]:
        wrong.append(
            f"{figures['missing']:,} {'number is' if figures['missing'] == 1 else 'numbers are'} missing."
        )
    if claim:
        if claim.records is not None and claim.records != figures["records"]:
            wrong.append(f"The source states {claim.records:,} records, {figures['records']:,} "
                         "are stored.")  # fmt: skip
        if claim.amount_minor is not None and claim.amount_minor != figures["amount_minor"]:
            wrong.append(f"The source states a total of {claim.amount_minor:,}, the stored "
                         f"records add up to {figures['amount_minor']:,}.")  # fmt: skip
    if wrong:
        return ("mismatch" if is_over else "open"), wrong
    if plan.has_statement and claim is None:
        return ("no_claim" if is_over else "open"), ["The source has not stated its totals."]
    if not plan.has_statement and not plan.has_sequence:
        return "no_claim", ["Nothing says how many records there should be."]
    return "complete", []


class CompletenessService:
    def __init__(self, pg: Postgres, db: Database, delivery: DeliveryService) -> None:
        self.pg, self.db, self.delivery = pg, db, delivery
        self.plans = Store(pg, "completeness", CompletenessPlan, "plan")
        self.rules = RuleService(db)
        self.events = f"{db.analytics}.security_events"

    def save_plan(self, data: PlanInput, actor: str) -> Any:
        plan = CompletenessPlan(**data.model_dump(exclude={"source"}))
        found = self.plans.named(data.source)
        if found:
            return self.plans.update(found.id, data.source, plan, actor)
        return self.plans.create(data.source, plan, actor)

    # --- what sources state ------------------------------------------------------------------

    def claim(self, data: Claim, origin: str) -> None:
        if data.first_number is not None and data.last_number is not None and (
            data.last_number < data.first_number
        ):  # fmt: skip
            raise BadRequestError("The last number is before the first.")
        self.pg.run(
            "INSERT INTO source_claims (source_name, business_date, batch, records, amount_minor, "
            "currency, first_number, last_number, received_from) VALUES (%s, %s, %s, %s, %s, %s, "
            "%s, %s, %s) ON CONFLICT (tenant, source_name, business_date, batch) DO UPDATE SET "
            "records = excluded.records, amount_minor = excluded.amount_minor, currency = "
            "excluded.currency, first_number = excluded.first_number, last_number = "
            "excluded.last_number, received_from = excluded.received_from, received_at = now()",
            [data.source, data.business_date, data.batch, data.records, data.amount_minor,
             data.currency, data.first_number, data.last_number, origin[:254]],
        )  # fmt: skip

    def read_statements(self, source: str, since: datetime) -> int:
        """Closing events that the source wrote into its own log."""
        rows = self.db.query(
            f"SELECT fields['business_date'], fields['batch'], fields['records'], "
            f"fields['amount_minor'], fields['currency'], fields['first_number'], "
            f"fields['last_number'], timestamp, event_id FROM {self.events} "
            "WHERE source_name = {s:String} AND action = 'batch_closed' "
            "AND received_at >= {t:DateTime64(3, 'UTC')} ORDER BY timestamp LIMIT 10000",
            {"s": source, "t": since},
        ).rows  # fmt: skip
        for day, batch, records, amount, currency, first, last, at, event in rows:
            try:
                when = date.fromisoformat(day) if day else at.date()
            except ValueError:
                continue
            self.claim(Claim(
                source=source, business_date=when, batch=batch[:120],
                records=int(records) if records.isdigit() else None,
                amount_minor=Decimal(amount) if amount.isdigit() else None,
                currency=currency[:3], first_number=int(first) if first.isdigit() else None,
                last_number=int(last) if last.isdigit() else None), f"event:{event}")  # fmt: skip
        return len(rows)

    def _claims(self, source: str, day: date) -> dict[str, Claim]:
        rows = self.pg.all(
            "SELECT batch, records, amount_minor, currency, first_number, last_number "
            "FROM source_claims WHERE source_name = %s AND business_date = %s", [source, day])  # fmt: skip
        return {r["batch"]: Claim(source=source, business_date=day, **r) for r in rows}

    # --- what is stored ----------------------------------------------------------------------

    def _where(self, source: str, day: date, batch: str) -> tuple[str, dict[str, Any]]:
        # A day either side, so that one day of payments does not read all partitions.
        where = (
            "source_name = {s:String} AND action != 'batch_closed' "
            "AND fields['business_date'] = {d:String} "
            "AND timestamp >= {a:DateTime64(3, 'UTC')} AND timestamp < {b:DateTime64(3, 'UTC')}"
        )
        start = datetime.combine(day, time(), UTC)
        params: dict[str, Any] = {"s": source, "d": day.isoformat(),
                                  "a": start - timedelta(days=2), "b": start + timedelta(days=5)}  # fmt: skip
        if batch:
            where += " AND fields['batch'] = {batch:String}"
            params["batch"] = batch
        return where, params

    def figures(
        self, source: str, day: date, plan: CompletenessPlan, batch: str = "",
        claim: Claim | None = None,
    ) -> dict[str, Any]:  # fmt: skip
        where, params = self._where(source, day, batch)
        number = "toUInt64OrNull(fields['sequence'])"
        row = self.db.query(
            f"SELECT count(), uniqExact(if(fields['sequence'] != '', fields['sequence'], "
            f"toString(event_id))), min({number}), max({number}), uniqExactIf({number}, {number} "
            f"IS NOT NULL), countIf(received_at > timestamp + INTERVAL {int(plan.late_minutes)} "
            f"MINUTE), countIf(timestamp > received_at + INTERVAL {int(plan.clock_seconds)} SECOND), "
            f"quantile(0.5)(dateDiff('second', timestamp, received_at)), max(received_at), "
            f"countIf({number} IS NULL) FROM {self.events} WHERE {where}", params,
        ).rows[0]  # fmt: skip
        stored, records, first, last, numbers, late, ahead, delay, newest, unnumbered = row
        # The sum takes each number once, as a repeated delivery is not a second payment.
        amount = self.db.query(
            f"SELECT sum(a) FROM (SELECT any(toInt64OrZero(fields['amount_minor'])) AS a "
            f"FROM {self.events} WHERE {where} GROUP BY if(fields['sequence'] != '', "
            f"fields['sequence'], toString(event_id)))", params).rows[0][0]  # fmt: skip
        gaps = self._gaps(where, params, first, last, claim) if plan.has_sequence else []
        # Records of one request arrive together, so only the order of requests says something.
        backwards = self.db.query(
            f"SELECT sum(arrayCount(x -> x < before, numbers)) FROM (SELECT groupArray({number}) AS numbers, "
            f"max(max({number})) OVER (ORDER BY received_at ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS "
            f"before FROM {self.events} WHERE {where} AND {number} IS NOT NULL GROUP BY received_at)", params
        ).rows[0][0]  # fmt: skip
        return {
            "stored": int(stored), "records": int(records), "duplicates": int(stored - records),
            "amount_minor": Decimal(int(amount)), "first": first, "last": last,
            "numbers": int(numbers), "unnumbered": int(unnumbered),
            "missing": sum(b - a + 1 for a, b in gaps), "gaps": gaps[:50], "late": int(late),
            "clock_ahead": int(ahead), "out_of_order": int(backwards),
            "median_delay_seconds": round(float(delay or 0)) if stored else None,
            "newest": newest.isoformat() if stored else None,
        }  # fmt: skip

    def _gaps(
        self, where: str, params: dict[str, Any], first: int | None, last: int | None,
        claim: Claim | None,
    ) -> list[tuple[int, int]]:  # fmt: skip
        """Ranges of numbers that did not come, also before the first and after the last."""
        begin = claim.first_number if claim and claim.first_number is not None else first
        end = claim.last_number if claim and claim.last_number is not None else last
        if begin is None or end is None:
            return []
        if first is None or last is None:
            return [(begin, end)]
        number = "toUInt64OrNull(fields['sequence'])"
        rows = self.db.query(
            f"SELECT n, following FROM (SELECT n, leadInFrame(n, 1, n + 1) OVER (ORDER BY n ROWS "
            f"BETWEEN CURRENT ROW AND 1 FOLLOWING) AS following FROM (SELECT DISTINCT "
            f"assumeNotNull({number}) AS n FROM {self.events} WHERE {where} AND {number} IS NOT NULL)) "
            f"WHERE following > n + 1 ORDER BY n LIMIT {MAX_GAPS}", params).rows  # fmt: skip
        gaps = [(int(a) + 1, int(b) - 1) for a, b in rows]
        if begin < first:
            gaps.insert(0, (begin, int(first) - 1))
        if end > last:
            gaps.append((int(last) + 1, end))
        return gaps

    # --- the check ---------------------------------------------------------------------------

    def _is_over(self, day: date, plan: CompletenessPlan, now: datetime) -> bool:
        hour, minute = map(int, plan.cutoff.split(":"))
        end = datetime.combine(day, time(hour, minute), ZoneInfo(plan.timezone))
        return now >= end + timedelta(minutes=plan.grace_minutes)

    def check_day(
        self, source: str, day: date, now: datetime | None = None
    ) -> list[dict[str, Any]]:
        found = self.plans.named(source)
        if found is None:
            raise NotFoundError("There is no plan for this source.")
        plan, now = found.data, now or datetime.now(UTC)
        claims = self._claims(source, day)
        where, params = self._where(source, day, "")
        batches = {str(b) for b, in self.db.query(
            f"SELECT DISTINCT fields['batch'] FROM {self.events} WHERE {where} LIMIT 1000", params
        ).rows}  # fmt: skip
        # A statement for the whole day is compared with all batches together.
        wanted = ({b for b in claims if b} | ({""} if "" in claims or batches <= {""} else set())
                  | {b for b in batches if b and "" not in claims})  # fmt: skip
        results = []
        is_over = self._is_over(day, plan, now)
        for batch in sorted(wanted):
            claim = claims.get(batch)
            figures = self.figures(source, day, plan, batch, claim)
            if not figures["stored"] and claim is None:
                continue
            status, wrong = judge(figures, claim, plan, is_over=is_over)
            results.append(self._keep(source, day, batch, plan, status, figures, claim, wrong))
        return results

    def _keep(
        self, source: str, day: date, batch: str, plan: CompletenessPlan, status: Status,
        figures: dict[str, Any], claim: Claim | None, wrong: list[str],
    ) -> dict[str, Any]:  # fmt: skip
        content = {**figures, "wrong": wrong,
                   "claim": claim.model_dump(mode="json", exclude={"source"}) if claim else None}  # fmt: skip
        before = self.pg.one(
            "SELECT status FROM reconciliations WHERE source_name = %s AND business_date = %s "
            "AND batch = %s", [source, day, batch])  # fmt: skip
        self.pg.run(
            "INSERT INTO reconciliations (source_name, business_date, batch, status, figures) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (tenant, source_name, business_date, batch) "
            "DO UPDATE SET status = excluded.status, figures = excluded.figures, checked_at = now(), "
            # An explanation belongs to the difference that somebody saw.
            "explained_by = CASE WHEN excluded.status = 'complete' THEN '' ELSE "
            "reconciliations.explained_by END, explanation = CASE WHEN excluded.status = 'complete' "
            "THEN '' ELSE reconciliations.explanation END",
            [source, day, batch, status, json.dumps(content, default=str)],
        )
        last = before["status"] if before else ""
        name = f"{source}, {day}" + (f", batch {batch}" if batch else "")
        if status in ("mismatch", "no_claim") and last not in ("mismatch", "no_claim"):
            self._tell(plan, f"{source}:{day}:{batch}:bad", f"Records are missing: {name}"
                       if status == "mismatch" else f"Totals are missing: {name}", " ".join(wrong))  # fmt: skip
        elif status == "complete" and last in ("mismatch", "no_claim"):
            self._tell(plan, f"{source}:{day}:{batch}:good", f"Over: {name} is complete",
                       "Every record that the source states has arrived.")  # fmt: skip
        return {"source": source, "business_date": day, "batch": batch, "status": status,
                "figures": content}  # fmt: skip

    def _tell(self, plan: CompletenessPlan, dedupe: str, subject: str, text: str) -> None:
        self.delivery.queue("source", f"complete:{dedupe}", subject, text, link="/sources",
                            severity="high", owner=plan.owner)  # fmt: skip

    def check(self, now: datetime | None = None) -> int:
        """The last days of every source that has a plan, and its mandatory fields."""
        now = now or datetime.now(UTC)
        count = 0
        for record in self.plans.all():
            source, plan = record.name, record.data
            self.read_statements(source, now - timedelta(days=DAYS + 1))
            today = now.astimezone(ZoneInfo(plan.timezone)).date()
            for back in range(DAYS):
                count += len(self.check_day(source, today - timedelta(days=back), now))
            self.check_fields(source, plan, now)
        return count

    # --- fields that a payment must have ----------------------------------------------------

    def check_fields(self, source: str, plan: CompletenessPlan, now: datetime) -> list[str]:
        """Compares the last hour with the day before. A lost field is told once, and once more when
        it is back."""
        if not plan.mandatory:
            return []
        shares = ", ".join(
            f"avg(fields[{{f{i}:String}}] != '')" for i in range(len(plan.mandatory))
        )
        params: dict[str, Any] = {f"f{i}": n.removeprefix("fields.")
                                  for i, n in enumerate(plan.mandatory)}  # fmt: skip
        sql = (f"SELECT count(), {shares} FROM {self.events} WHERE source_name = {{s:String}} "
               "AND category = 'payment' AND action != 'batch_closed' "
               "AND received_at > {a:DateTime64(3, 'UTC')} AND received_at <= {b:DateTime64(3, 'UTC')}")  # fmt: skip
        recent = self.db.query(
            sql, {**params, "s": source, "a": now - timedelta(hours=1), "b": now}
        ).rows[0]
        before = self.db.query(sql, {**params, "s": source, "a": now - timedelta(days=1),
                                     "b": now - timedelta(hours=1)}).rows[0]  # fmt: skip
        known = {r["subject"]: r for r in self.pg.all(
            "SELECT subject, since, details FROM source_problems WHERE source_name = %s "
            "AND kind = 'mandatory' AND resolved_at IS NULL", [source])}  # fmt: skip
        if recent[0] < MIN_EVENTS:
            return sorted(known)
        lost = []
        for index, name in enumerate(plan.mandatory, start=1):
            share, usual = float(recent[index]), float(before[index]) if before[0] else 1.0
            if share < 0.5 and (usual >= 0.5 or name in known):
                lost.append(name)
                if name not in known:
                    rules = needing(name, self.rules.all())
                    self.pg.run(
                        "INSERT INTO source_problems (source_name, source_type, kind, subject, "
                        "details, since) VALUES (%s, '', 'mandatory', %s, %s, %s) ON CONFLICT DO "
                        "NOTHING", [source, name, json.dumps({
                            "now": share, "usual": usual, "events": int(recent[0]), "rules": rules}), now],
                    )  # fmt: skip
                    self._tell(
                        plan, f"{source}:{name}:{now.timestamp():.0f}:lost",
                        f"Log source {source} lost the mandatory field {name}",
                        f"It is filled in {share:.0%} of {int(recent[0]):,} payments of the last "
                        f"hour, before in {usual:.0%}. Rules that need it: {', '.join(rules) or 'none'}.",
                    )  # fmt: skip
            elif name in known and share >= 0.8:
                self.pg.run(
                    "UPDATE source_problems SET resolved_at = %s WHERE source_name = %s AND "
                    "kind = 'mandatory' AND subject = %s AND resolved_at IS NULL", [now, source, name])  # fmt: skip
                since = known[name]["since"]
                self._tell(plan, f"{source}:{name}:{since.timestamp():.0f}:back",
                           f"Over: {source} sends {name} again",
                           f"It was missing for {(now - since).total_seconds() / 60:.0f} minutes. "
                           "Payments of that time may have to be sent again.")  # fmt: skip
        return lost

    # --- reading -----------------------------------------------------------------------------

    def results(self, source: str = "", days: int = 14) -> list[dict[str, Any]]:
        rows = self.pg.all(
            "SELECT source_name AS source, business_date, batch, status, figures, checked_at, "
            "explained_by, explanation FROM reconciliations WHERE (%(s)s = '' OR source_name = %(s)s) "
            "AND business_date > current_date - %(d)s::int ORDER BY business_date DESC, source_name, "
            "batch LIMIT 2000", {"s": source, "d": days})  # fmt: skip
        return [dict(r) for r in rows]

    def explain(self, source: str, day: date, batch: str, text: str, actor: str) -> None:
        """Says why a difference is fine. The difference stays visible."""
        if not self.pg.run(
            "UPDATE reconciliations SET explained_by = %s, explanation = %s WHERE source_name = %s "
            "AND business_date = %s AND batch = %s AND status IN ('mismatch', 'no_claim')",
            [actor, text, source, day, batch],
        ):  # fmt: skip
            raise NotFoundError("There is no difference to explain.")

    def delete_plan(self, plan_id: UUID, actor: str) -> str:
        return self.plans.delete(plan_id, actor)


def needing(name: str, rules: list[Rule]) -> list[str]:
    """Enabled rules that cannot work without this field."""
    found = []
    for rule in rules:
        if not rule.is_enabled:
            continue
        logic = rule.logic
        queries = [getattr(logic, n) for n in ("query", "expected") if hasattr(logic, n)]
        queries += [s.query for s in getattr(logic, "steps", [])]
        used = {t.field for q in queries for t in simple_terms(parse_query(q))}
        if name in used or name in required_fields(logic):
            found.append(rule.code or rule.name)
    return sorted(found)


def summary(results: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for result in results:
        counts[result["status"]] += 1
    return dict(counts)
