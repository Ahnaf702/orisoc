"""Runs of reports: one snapshot, its sum, its revisions, and who may read it.

The snapshot is made once and never changes. Every format, every download and every check comes
from it. Rights are looked at when it is made, when it is delivered and at every download.
"""

import hashlib
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.core.errors import AppError, BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.reporting import formats
from app.reporting.catalog import Designs, Language, Part, Template
from app.reporting.datasets import DATASETS, Period, read
from app.reporting.metrics import WORK, dictionary, measure
from app.reporting.metrics import version as dictionary_version
from app.reporting.narrative import check, facts, write
from app.reporting.tables import canonical, plain
from app.services.access import View
from app.services.store import Store
from app.services.users import Permission

logger = logging.getLogger("reporting")
FORMAT = "orisoc-report-1"
Email = Annotated[
    str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=3, max_length=254)
]
STATES = ("queued", "running", "draft", "reviewed", "final", "superseded", "failed", "cancelled")


class RunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template: str = Field(max_length=80)
    start: AwareDatetime
    end: AwareDatetime
    case_id: UUID | None = None
    language: Language = "en"
    remarks: str = Field(default="", max_length=10_000)
    narrative: Literal["none", "fixed", "model"] = "fixed"
    label: str = Field(default="", max_length=120)  # such as: Synthetic example data

    @model_validator(mode="after")
    def _order(self) -> "RunInput":
        if self.end <= self.start:
            raise ValueError("The end has to be after the start.")
        if self.end - self.start > timedelta(days=400):
            raise ValueError("A report covers at most 400 days.")
        return self


class Correction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    why: str = Field(min_length=10, max_length=2000)
    remarks: str = Field(default="", max_length=10_000)
    read_again: bool = False  # the data as they are now, instead of the same snapshot


class LinkInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recipient: Email
    form: formats.Form = "pdf"
    hours: int = Field(default=72, ge=1, le=720)
    max_uses: int = Field(default=5, ge=1, le=100)
    release: bool = False  # to somebody who lacks the rights for the data in it
    why: str = Field(default="", max_length=1000)


class Policy(BaseModel):
    """Who may get reports at all."""

    model_config = ConfigDict(extra="forbid")
    recipients: list[Email] = Field(
        default_factory=list, max_length=500
    )  # addresses, or "@bank.example". Empty: every account
    max_hours: int = Field(default=168, ge=1, le=720)
    watermark: bool = True

    def allows(self, email: str) -> bool:
        return (
            not self.recipients
            or email in self.recipients
            or f"@{email.rpartition('@')[2]}" in self.recipients
        )


_COLUMNS = ("id, template, template_version, title, audience, class, parameters, from_ts, to_ts, status, snapshot_at, sha256, needs, sight, revision, corrects, why, "
            "narrative, language, schedule_id, period_key, made_by, made_at, reviewed_by, reviewed_at, approved_by, approved_at, duration_ms, problem, attempts")  # fmt: skip


class ReportEngine:
    def __init__(self, pg: Postgres, view: View | None = None) -> None:
        self.pg = pg
        self.view = view or View()
        self.designs = Designs(pg)
        self.policies = Store(pg, "report_policy", Policy, "rule for reports")

    def policy(self) -> Policy:
        found = self.policies.named("policy")
        return found.data if found else Policy()

    def save_policy(self, data: Policy, actor: str) -> Policy:
        before = self.policies.named("policy")
        made = (
            self.policies.update(before.id, "policy", data, actor)
            if before
            else self.policies.create("policy", data, actor)
        )
        return made.data

    # --- the snapshot --------------------------------------------------------------------------

    def build(self, services: Any, template: Template, period: Period, permissions: frozenset[Permission], *, remarks: str = "", label: str = "",
              rows: int = 0, run_id: UUID | None = None) -> tuple[dict[str, Any], list[str]]:  # fmt: skip
        """The content of a report and the rights that a reader needs for it."""
        parts: list[dict[str, Any]] = []
        needs: set[str] = set()
        excluded: list[str] = []
        tables: dict[str, Any] = {}
        # The remarks of a person are always P0, so the other parts keep their references.
        start = [(0, Part(kind="text", title="Remarks", text=remarks))] if remarks.strip() else []
        for number, part in [*start, *enumerate(template.parts, 1)]:
            if run_id and self._is_stopped(run_id):
                raise ConflictError("The report was stopped.")
            made: dict[str, Any] = {
                "ref": f"P{number}",
                "kind": part.kind,
                "title": part.title,
                "title_bn": part.title_bn,
            }
            if part.kind == "text":
                made["text"] = part.text
            elif part.kind == "metrics":
                made["title"] = part.title or "Figures"
                made["values"] = [
                    measure(m, services, period, permissions, compare=part.compare).plain()
                    for m in part.metrics
                ]
                needs |= {
                    n for v in made["values"] if v["status"] != "denied" for n in WORK[v["id"]][0]
                }
            elif part.dataset:
                dataset = DATASETS[part.dataset]
                table = tables.get(part.dataset) or read(
                    dataset, services, period, permissions, limit=5000
                )
                tables[part.dataset] = table
                content = table.plain()
                keep = [
                    i
                    for i, c in enumerate(dataset.columns)
                    if not part.columns or c in part.columns
                ]
                limit = min(part.rows, rows or part.rows)
                made |= {"dataset": part.dataset, "title": part.title or dataset.title, "status": table.status, "note": table.note, "source": table.source,
                         "total": table.total, "columns": [dataset.columns[i] for i in keep], "rows": [[r[i] for i in keep] for r in content["rows"][:limit]]}  # fmt: skip
                if table.total > limit and table.status == "ok":
                    made["note"] = (
                        " ".join(
                            x
                            for x in (table.note, f"The first {limit:,} of {table.total:,} rows.")
                            if x and "The first" not in table.note
                        )
                        or table.note
                    )
                if part.kind == "chart" and not content["rows"]:
                    continue
                if table.status == "denied" or (
                    part.kind == "table" and table.status in ("unknown", "failed")
                ):
                    excluded.append(f"{dataset.title}: {table.note}")
                if table.status != "denied":
                    needs |= set(dataset.needs)
            parts.append(made)
        if self.view.compartments:
            excluded.append("Cases of groups that the maker of this report is not in.")
        doc = {
            "format": FORMAT, "tenant": self.pg.tenant, "title": template.title, "title_bn": template.title_bn, "template": template.id,
            "template_version": template.version, "dictionary_version": f"metrics {dictionary_version()}", "audience": template.audience, "class": template.data_class,
            "from": plain(period.start), "to": plain(period.end), "snapshot_at": plain(period.now), "case": plain(period.case_id), "brand": template.brand.model_dump(),
            "label": label, "parts": parts, "coverage": self._coverage(services, period, permissions), "excluded": list(dict.fromkeys(excluded)),
            "definitions": {m: dictionary()[m].formula for m in sorted({v["id"] for p in parts for v in p.get("values", [])})},
        }  # fmt: skip
        return plain(doc), sorted(needs)

    @staticmethod
    def _coverage(
        services: Any, period: Period, permissions: frozenset[Permission]
    ) -> dict[str, Any]:
        """A report whose sources were silent says so on its first page."""
        if "sources:read" not in permissions:
            return {"text": "Not shown: you need the right sources:read."}
        try:
            found = measure("source_coverage", services, period, permissions)
            named = [
                f"{r['source_name']} ({r['kind']}{' ' + r['subject'] if r['subject'] else ''})"
                for r in services.pg.all(
                    "SELECT source_name, kind, subject FROM source_problems WHERE since < %s AND (resolved_at IS NULL OR resolved_at >= %s) "
                    "ORDER BY resolved_at IS NOT NULL, since, source_name, kind, subject",
                    [period.end, period.start],
                )
            ]
            problems = len(named)
        except AppError as exc:
            return {"text": f"unknown: {exc.message}"}
        if found.status != "ok":
            return {"text": f"unknown. {found.note}", "problems": problems}
        text = f"{found.numerator:.0f} of {found.denominator:.0f} expected sources sent readable records. {problems} problems of sources fall into this period."
        if named:
            text += (
                f" What is missing: {', '.join(named[:10])}{' and more' if problems > 10 else ''}."
            )
        return {
            "text": text,
            "expected": found.denominator,
            "received": found.numerator,
            "problems": problems,
        }

    def _is_stopped(self, run_id: UUID) -> bool:
        row = self.pg.one("SELECT status FROM report_runs WHERE id = %s", [run_id])
        return row is None or row["status"] == "cancelled"

    # --- runs -------------------------------------------------------------------------------------

    def start(
        self,
        data: RunInput,
        actor: str,
        *,
        schedule_id: UUID | None = None,
        key: str = "",
        limit: bool = True,
    ) -> dict[str, Any] | None:
        """Writes the run down. The same key never makes a second report."""
        template = self.designs.find(data.template)
        if template.needs_case and data.case_id is None:
            raise BadRequestError("This report is about one case. Choose the case.")
        busy = self.pg.one(
            "SELECT count(*) AS n FROM report_runs WHERE status IN ('queued', 'running') AND made_at > now() - interval '15 minutes'"
        )
        if limit and busy and busy["n"] >= 10:
            raise ConflictError("Ten reports are being made already. Try again in a minute.")
        if key and schedule_id is None:
            known = self.pg.one(
                f"SELECT {_COLUMNS} FROM report_runs WHERE period_key = %s AND made_by = %s AND schedule_id IS NULL",
                [key, actor],
            )
            if known:
                return dict(known)
        row = self.pg.one(
            "INSERT INTO report_runs (template, template_version, title, audience, class, parameters, from_ts, to_ts, language, schedule_id, period_key, made_by, sight) "
            f"VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING {_COLUMNS}",
            [template.id, template.version, template.title, template.audience, template.data_class, Jsonb(data.model_dump(mode="json")), data.start, data.end,
             data.language, schedule_id, key, actor, ",".join(self.view.compartments)])  # fmt: skip
        return dict(row) if row else None

    def work(
        self,
        run_id: UUID,
        services: Any,
        permissions: frozenset[Permission],
        provider: Any = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Makes the snapshot of a run that waits. An error is kept with the run."""
        row = self.pg.one(
            f"UPDATE report_runs SET status = 'running', attempts = attempts + 1 WHERE id = %s AND status = 'queued' RETURNING {_COLUMNS}",
            [run_id],
        )
        if row is None:
            return self.get(run_id)
        began, data = time.monotonic(), RunInput(**row["parameters"])
        try:
            template = self.designs.find(data.template)
            period = Period(data.start, data.end, now or datetime.now(UTC), data.case_id)
            doc, needs = self.build(
                services,
                template,
                period,
                permissions,
                remarks=data.remarks,
                label=data.label,
                run_id=run_id,
            )
            told = None
            if template.narrative and data.narrative != "none":
                # A text is written in the language of the report. The figures have every language.
                told = (
                    write(doc, provider, row["made_by"], data.language)
                    if data.narrative == "model" and provider
                    else write(doc, None, "", data.language)
                )
                told["language"] = data.language
            text = canonical(doc)
            done = self.pg.one(
                "UPDATE report_runs SET status = 'draft', snapshot = %s, snapshot_at = %s, sha256 = %s, needs = %s, narrative = %s, duration_ms = %s, problem = '' "
                f"WHERE id = %s AND status = 'running' RETURNING {_COLUMNS}",
                [Jsonb(doc), period.now, hashlib.sha256(text.encode()).hexdigest(), needs, Jsonb(told) if told else None, round((time.monotonic() - began) * 1000), run_id])  # fmt: skip
            return dict(done) if done else self.get(run_id)
        except Exception as exc:
            # A run never stays half made, whatever went wrong.
            known = isinstance(exc, AppError)
            problem = (
                exc.message if isinstance(exc, AppError) else "Something went wrong on the server."
            )
            logger.log(
                logging.WARNING if known else logging.ERROR,
                "report_failed",
                extra={"run": str(run_id)},
                exc_info=not known,
            )
            self.pg.run("UPDATE report_runs SET status = 'failed', problem = %s, duration_ms = %s WHERE id = %s AND status = 'running'",
                        [problem[:1000], round((time.monotonic() - began) * 1000), run_id])  # fmt: skip
            return self.get(run_id)

    def recover(self) -> int:
        """A run that a restart broke off is tried again, three times at most."""
        self.pg.run(
            "UPDATE report_runs SET status = 'failed', problem = 'It was broken off three times.' WHERE status = 'running' AND attempts >= 3 AND made_at < now() - interval '15 minutes'"
        )
        return self.pg.run(
            "UPDATE report_runs SET status = 'queued' WHERE status = 'running' AND made_at < now() - interval '15 minutes'"
        )

    def cancel(self, run_id: UUID) -> dict[str, Any]:
        row = self.pg.one(
            f"UPDATE report_runs SET status = 'cancelled' WHERE id = %s AND status IN ('queued', 'running') RETURNING {_COLUMNS}",
            [run_id],
        )
        if row is None:
            raise ConflictError("This report is done already.")
        return dict(row)

    def get(self, run_id: UUID) -> dict[str, Any]:
        row = self.pg.one(f"SELECT {_COLUMNS} FROM report_runs WHERE id = %s", [run_id])
        if row is None:
            raise NotFoundError("This report does not exist.")
        return dict(row)

    def refusal(self, row: dict[str, Any], permissions: frozenset[Permission]) -> str:
        """Why somebody may not read a report, or nothing. Looked at again every time."""
        if "reports:read" not in permissions:
            return "You may not read reports."
        if lacking := sorted(set(row["needs"]) - permissions):
            return f"This report has data for which you need the right {', '.join(lacking)}."
        if set(self.view.compartments) - set(filter(None, row["sight"].split(","))):
            return "This report can hold cases of a group that you are not in."
        return ""

    def recent(
        self,
        permissions: frozenset[Permission],
        *,
        template: str = "",
        status: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Only reports that the person may open. How many others there are is not said."""
        rows = self.pg.all(
            f"SELECT {_COLUMNS} FROM report_runs WHERE (%(t)s = '' OR template = %(t)s) AND (%(s)s = '' OR status = %(s)s) ORDER BY made_at DESC LIMIT 1000",
            {"t": template, "s": status})  # fmt: skip
        good = [dict(r) for r in rows if not self.refusal(dict(r), permissions)]
        return {"runs": good[:limit], "total": len(good)}

    def snapshot(self, run_id: UUID) -> dict[str, Any]:
        row = self.pg.one("SELECT snapshot, sha256 FROM report_runs WHERE id = %s", [run_id])
        if row is None:
            raise NotFoundError("This report does not exist.")
        if row["snapshot"] is None:
            raise ConflictError("This report is not ready.")
        return {
            "snapshot": row["snapshot"],
            "is_intact": hashlib.sha256(canonical(row["snapshot"]).encode()).hexdigest()
            == row["sha256"],
        }

    def note(self, run_id: UUID, actor: str, what: str, form: str = "", **details: Any) -> None:
        self.pg.run(
            "INSERT INTO report_access (run_id, actor, what, form, details) VALUES (%s, %s, %s, %s, %s)",
            [run_id, actor, what, form, Jsonb(details)],
        )

    def access(self, run_id: UUID) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.pg.all(
                "SELECT ts, actor, what, form, details FROM report_access WHERE run_id = %s ORDER BY id DESC LIMIT 500",
                [run_id],
            )
        ]

    def render(
        self,
        row: dict[str, Any],
        form: formats.Form,
        language: Language,
        *,
        reader: str,
        sign: Any = None,
    ) -> tuple[str, bytes]:
        found = self.snapshot(row["id"])
        if not found["is_intact"]:
            raise ConflictError(
                "The stored report does not fit its sum. Somebody changed it, so it is not given out."
            )
        doc = found["snapshot"]
        mark = " ".join(
            x
            for x in (
                doc["label"],
                f"{reader}, {datetime.now(UTC):%Y-%m-%d %H:%M} UTC"
                if self.policy().watermark and doc["class"] != "internal"
                else "",
            )
            if x
        )
        before = self.get(row["corrects"]) if row["corrects"] else None
        head = formats.Head(
            run_id=str(row["id"]), status=row["status"], revision=row["revision"], made_by=row["made_by"], made_at=row["made_at"], sha256=row["sha256"],
            reviewed_by=row["reviewed_by"], approved_by=row["approved_by"], corrects=str(before["id"]) if before else "", why=row["why"], language=language,
            watermark=mark, narrative=row["narrative"] if (row["narrative"] or {}).get("language", language) == language else None)  # fmt: skip
        name = f"{row['template'].replace('own:', 'report-')[:40]}-{row['from_ts']:%Y-%m-%d}-r{row['revision']}.{form}"
        if form == "zip":
            if sign is None:
                raise ConflictError("Signing is not set up, so a signed file cannot be made.")
            return name, formats.to_zip(doc, head, sign)
        return name, formats.MAKERS[form](doc, head)

    # --- review, approval and correction --------------------------------------------------------

    def review(self, run_id: UUID, actor: str, *, is_same: bool) -> dict[str, Any]:
        row = self.get(run_id)
        if row["status"] != "draft":
            raise ConflictError("Only a draft can be reviewed.")
        if is_same:
            raise ForbiddenError("Somebody else has to review what you made.")
        told = row["narrative"]
        if told:
            told = {**told, "checked_by": actor}
        self.pg.run("UPDATE report_runs SET status = 'reviewed', reviewed_by = %s, reviewed_at = now(), narrative = %s WHERE id = %s AND status = 'draft'",
                    [actor, Jsonb(told) if told else None, run_id])  # fmt: skip
        return self.get(run_id)

    def approve(self, run_id: UUID, actor: str, *, is_same: bool) -> dict[str, Any]:
        """Makes it final. The report that it corrects stays readable and is marked."""
        row = self.get(run_id)
        if row["status"] != "reviewed":
            raise ConflictError("A report is reviewed before it becomes final.")
        if is_same:
            raise ForbiddenError("Somebody else has to approve what you made.")
        with self.pg.tx() as c:
            c.execute(
                "UPDATE report_runs SET status = 'final', approved_by = %s, approved_at = now() WHERE id = %s AND status = 'reviewed'",
                [actor, run_id],
            )
            if row["corrects"]:
                c.execute(
                    "UPDATE report_runs SET status = 'superseded' WHERE id = %s", [row["corrects"]]
                )
        return self.get(run_id)

    def edit_narrative(
        self, run_id: UUID, sentences: list[dict[str, Any]], actor: str
    ) -> dict[str, Any]:
        """A person changes the text. The figures stay, and the text has to fit them."""
        row = self.get(run_id)
        if row["status"] != "draft":
            raise ConflictError("Only the text of a draft can change. Make a correction instead.")
        good, bad = check({"sentences": sentences}, facts(self.snapshot(run_id)["snapshot"]))
        if bad:
            raise BadRequestError(f"“{bad[0]['text'][:80]}” does not hold. {bad[0]['why']}")
        told = {**(row["narrative"] or {"by": "OriSOC", "model": "", "rejected": [], "note": "", "checked_by": ""}), "sentences": good, "edited_by": actor,
                "language": row["language"]}  # fmt: skip
        self.pg.run("UPDATE report_runs SET narrative = %s WHERE id = %s", [Jsonb(told), run_id])
        return self.get(run_id)

    def correct(self, run_id: UUID, data: Correction, actor: str) -> dict[str, Any]:
        """A new revision. The old one is not touched until somebody approved this one."""
        row = self.get(run_id)
        if row["status"] != "final":
            raise ConflictError("Only a final report is corrected. Make a draft again instead.")
        if self.pg.one(
            "SELECT 1 AS n FROM report_runs WHERE corrects = %s AND status NOT IN ('failed', 'cancelled')",
            [run_id],
        ):
            raise ConflictError("There is a correction of this report already.")
        values = {
            **row["parameters"],
            "remarks": data.remarks or row["parameters"].get("remarks", ""),
        }
        made = self.pg.one(
            "INSERT INTO report_runs (template, template_version, title, audience, class, parameters, from_ts, to_ts, language, made_by, sight, revision, corrects, why) "
            f"SELECT template, template_version, title, audience, class, %s, from_ts, to_ts, language, %s, %s, revision + 1, id, %s FROM report_runs WHERE id = %s RETURNING {_COLUMNS}",
            [Jsonb(values), actor, row["sight"] if not data.read_again else ",".join(self.view.compartments), data.why, run_id])  # fmt: skip
        if not data.read_again:
            # The same data with another remark: nothing is counted again.
            old = self.snapshot(run_id)["snapshot"]
            parts = [p for p in old["parts"] if p["ref"] != "P0"]
            doc = (
                {
                    **old,
                    "parts": [
                        {
                            "ref": "P0",
                            "kind": "text",
                            "title": "Remarks",
                            "title_bn": "",
                            "text": data.remarks,
                        },
                        *parts,
                    ],
                }
                if data.remarks
                else old
            )
            self.pg.run("UPDATE report_runs SET status = 'draft', snapshot = %s, snapshot_at = %s, sha256 = %s, needs = %s, narrative = %s WHERE id = %s",
                        [Jsonb(doc), row["snapshot_at"], hashlib.sha256(canonical(doc).encode()).hexdigest(), row["needs"],
                         Jsonb({**row["narrative"], "checked_by": ""}) if row["narrative"] else None, (made or {})["id"]])  # fmt: skip
        return self.get((made or {})["id"])

    def delete(self, run_id: UUID) -> None:
        row = self.get(run_id)
        if row["status"] in ("reviewed", "final", "superseded"):
            raise ConflictError("A report that somebody reviewed stays. Correct it instead.")
        self.pg.run("DELETE FROM report_runs WHERE id = %s", [run_id])

    # --- links ------------------------------------------------------------------------------------

    def share(
        self,
        run_id: UUID,
        data: LinkInput,
        actor: str,
        permissions: frozenset[Permission],
        recipient: Any,
        recipient_rights: frozenset[Permission],
    ) -> dict[str, Any]:
        """A link for one account. It needs a sign-in, ends, and can be taken back."""
        row, policy = self.get(run_id), self.policy()
        if recipient is None or not recipient.is_active or recipient.tenant != self.pg.tenant:
            raise BadRequestError("The recipient needs an active account here.")
        if not policy.allows(data.recipient):
            raise ForbiddenError("This recipient is not on the list of recipients of reports.")
        if row["status"] not in ("draft", "reviewed", "final"):
            raise ConflictError("This report cannot be shared.")
        if data.release:
            if row["status"] != "final" or row["class"] == "restricted":
                raise ConflictError(
                    "Only a final report that is not restricted can be released to somebody without the rights."
                )
            if "reports:approve" not in permissions:
                raise ForbiddenError(
                    "To release a report to somebody without the rights you need the right reports:approve."
                )
            if len(data.why.strip()) < 10:
                raise BadRequestError(
                    "Say why this person gets a report without the rights for its data."
                )
        elif lacking := sorted(set(row["needs"]) - recipient_rights):
            raise ForbiddenError(f"The recipient lacks the right {', '.join(lacking)}.")
        made = self.pg.one(
            "INSERT INTO report_links (run_id, form, recipient, is_release, why, made_by, expires_at, max_uses) VALUES (%s, %s, %s, %s, %s, %s, now() + make_interval(hours => %s), %s) RETURNING *",
            [run_id, data.form, data.recipient, data.release, data.why, actor, min(data.hours, policy.max_hours), data.max_uses])  # fmt: skip
        self.note(run_id, actor, "link", data.form, recipient=data.recipient, release=data.release)
        return dict(made or {})

    def links(self, run_id: UUID) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.pg.all(
                "SELECT * FROM report_links WHERE run_id = %s ORDER BY made_at DESC", [run_id]
            )
        ]

    def for_me(self, email: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.pg.all(
            "SELECT l.id, l.form, l.expires_at, l.max_uses - l.uses AS uses_left, l.made_by, r.title, r.status, r.from_ts, r.to_ts, r.class FROM report_links l JOIN report_runs r ON r.id = l.run_id "
            "WHERE l.recipient = %s AND l.revoked_at IS NULL AND l.expires_at > now() AND l.uses < l.max_uses ORDER BY l.made_at DESC LIMIT 100", [email.lower()])]  # fmt: skip

    def revoke(self, link_id: UUID, actor: str) -> dict[str, Any]:
        row = self.pg.one(
            "UPDATE report_links SET revoked_at = now(), revoked_by = %s WHERE id = %s AND revoked_at IS NULL RETURNING *",
            [actor, link_id],
        )
        if row is None:
            raise NotFoundError("This link does not exist or was taken back.")
        self.note(row["run_id"], actor, "link taken back", row["form"], recipient=row["recipient"])
        return dict(row)

    def open_link(
        self, link_id: UUID, email: str, permissions: frozenset[Permission]
    ) -> dict[str, Any]:
        """The report behind a link, when everything still holds at this moment."""
        link = self.pg.one("SELECT * FROM report_links WHERE id = %s", [link_id])
        if link is None or link["recipient"] != email.lower():
            # Nobody learns that a link for somebody else exists.
            raise NotFoundError("This link does not exist.")
        row = self.get(link["run_id"])
        why = ""
        if (
            link["revoked_at"]
            or link["expires_at"] <= datetime.now(UTC)
            or not self.policy().allows(email.lower())
        ):
            why = "This link has ended."
        elif link["is_release"]:
            if "reports:read" not in permissions:
                why = "You may not read reports."
            elif set(self.view.compartments) - set(filter(None, row["sight"].split(","))):
                why = "This report can hold cases of a group that you are not in."
            elif row["status"] not in ("final", "superseded"):
                why = "This report is not final any more."
        else:
            why = self.refusal(row, permissions)
        if not why and not self.pg.run(
            "UPDATE report_links SET uses = uses + 1 WHERE id = %s AND uses < max_uses", [link_id]
        ):
            why = "This link was used as often as it may be."
        if why:
            self.note(row["id"], email, "denied", link["form"], why=why)
            raise ForbiddenError(why)
        return {**row, "form": link["form"]}
