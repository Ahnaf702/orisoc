"""Reports as PDF and CSV: on request, or on a schedule."""

import csv
import io
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.errors import BadRequestError, NotFoundError
from app.core.postgres import Postgres
from app.services.csv_export import safe_cell
from app.services.semantic import TimeRange
from app.siem import rulebook
from app.siem.alerts import AlertService
from app.siem.assets import AssetService
from app.siem.delivery import DeliveryService
from app.siem.detections import RuleService
from app.siem.soc import SocService

logger = logging.getLogger("reports")
FONTS = Path(__file__).resolve().parent.parent / "fonts"
Kind = Literal["executive", "technical", "compliance", "assets"]
Period = Literal["daily", "weekly", "monthly"]
TITLES: dict[str, str] = {
    "executive": "Executive security report", "technical": "Threat detection report",
    "compliance": "Compliance evidence report", "assets": "Asset and vulnerability report",
    "case": "Investigation report",
}  # fmt: skip
_DAYS = {"daily": 1, "weekly": 7, "monthly": 30}


@dataclass
class Section:
    title: str
    text: list[str] = field(default_factory=list)
    header: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    widths: tuple[int, ...] = ()


class ScheduleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80)]
    kind: Kind
    period: Period = "weekly"
    hour: int = Field(default=6, ge=0, le=23)
    is_enabled: bool = True


class Schedule(ScheduleInput):
    id: UUID
    next_run: datetime
    updated_by: str


class ReportInfo(BaseModel):
    id: UUID
    kind: str
    title: str
    starts_at: datetime
    ends_at: datetime
    created_by: str
    created_at: datetime


# --- layout ----------------------------------------------------------------------------------


class _Pdf(FPDF):
    def __init__(self, title: str, subtitle: str) -> None:
        super().__init__(format="A4")
        self.report_title, self.subtitle = title, subtitle
        self.add_font("body", "", FONTS / "DejaVuSans.ttf")
        self.add_font("body", "B", FONTS / "DejaVuSans-Bold.ttf")
        self.set_auto_page_break(True, margin=18)
        self.set_title(title)
        self.set_creator("OriSOC")
        self.set_margins(18, 16, 18)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("body", "", 7.5)
        self.set_text_color(90)
        self.cell(0, 5, f"OriSOC. {self.report_title}. {self.subtitle}")
        self.cell(0, 5, f"{self.page_no()} of {{nb}}", align="R")
        self.set_text_color(0)


def to_pdf(title: str, subtitle: str, sections: Sequence[Section]) -> bytes:
    pdf = _Pdf(title, subtitle)
    pdf.add_page()
    pdf.set_font("body", "B", 19)
    pdf.multi_cell(0, 9, title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("body", "", 9.5)
    pdf.set_text_color(80)
    pdf.multi_cell(0, 6, subtitle, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(0)
    for section in sections:
        pdf.ln(5)
        if pdf.get_y() > 250:
            pdf.add_page()
        pdf.set_font("body", "B", 12)
        pdf.multi_cell(0, 7, section.title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("body", "", 9)
        for paragraph in section.text:
            pdf.multi_cell(0, 5, _printable(paragraph), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1)
        if section.header:
            if not section.rows:
                pdf.multi_cell(0, 5, "Nothing in this period.", new_x=XPos.LMARGIN,
                               new_y=YPos.NEXT)  # fmt: skip
                continue
            pdf.set_font("body", "", 8)
            with pdf.table(
                col_widths=section.widths or None, line_height=4.6, text_align="LEFT",
                borders_layout="HORIZONTAL_LINES", padding=0.8,
            ) as table:  # fmt: skip
                for line in ([section.header], section.rows):
                    for values in line:
                        row = table.row()
                        for value in values:
                            row.cell(_printable(value)[:600])
    return bytes(pdf.output())


def _printable(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%d %b %Y, %H:%M UTC")
    if isinstance(value, float):
        return f"{value:,.1f}"
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:,}"
    text = ", ".join(map(str, value)) if isinstance(value, list | tuple) else str(value)
    # Break long words such as command lines, which would not fit a column.
    return "".join(c if c.isprintable() or c == "\n" else " " for c in text)


def to_csv(sections: Sequence[Section]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    for section in sections:
        writer.writerow([section.title])
        for paragraph in section.text:
            writer.writerow([safe_cell(paragraph)])
        if section.header:
            writer.writerow(section.header)
            for row in section.rows:
                writer.writerow([
                    v.isoformat() if isinstance(v, datetime)
                    else safe_cell("; ".join(map(str, v)) if isinstance(v, list) else v)
                    for v in row
                ])  # fmt: skip
        writer.writerow([])
    return out.getvalue()


# --- content ---------------------------------------------------------------------------------


class ReportService:
    def __init__(self, pg: Postgres, db: Database, settings: IntelSettings) -> None:
        self.pg = pg
        self.db = db
        self.settings = settings
        self.soc = SocService(db)
        self.assets = AssetService(pg, db)
        self.alerts = AlertService(db)

    def build(self, kind: Kind, time_range: TimeRange) -> list[Section]:
        if kind == "executive":
            return self._executive(time_range)
        if kind == "technical":
            return self._technical(time_range)
        return self._compliance(time_range) if kind == "compliance" else self._assets()

    def _executive(self, time_range: TimeRange) -> list[Section]:
        r = self.soc.report(time_range)
        cases = self._cases(time_range)
        posture = self.assets.posture()
        by = r.alerts_by_severity
        serious = by.get("critical", 0) + by.get("high", 0)
        alerts = r.figures["alerts"]
        trend = (
            "as many as" if alerts.value == alerts.previous
            else f"{abs(alerts.value - alerts.previous):,.0f} "
                 f"{'more' if alerts.value > alerts.previous else 'fewer'} than"
        )  # fmt: skip
        summary = [
            f"{r.figures['events'].value:,.0f} events were collected. They led to "
            f"{alerts.value:,.0f} alerts, {trend} in the period before. {serious:,} of them were "
            "critical or high.",
            f"{len(cases):,} cases were open or closed in this period, and "
            f"{sum(1 for c in cases if c['status'] != 'closed'):,} of them are still open.",
        ]
        if r.minutes_to_acknowledge is not None:
            summary.append(
                f"On average, work on an alert began after {_duration(r.minutes_to_acknowledge)}"
                + (f" and ended after {_duration(r.minutes_to_close)}." if r.minutes_to_close
                   else ".")
            )  # fmt: skip
        if posture.get("exploited"):
            summary.append(
                f"{posture['exploited']:,} open vulnerabilities are known to be used by attackers."
            )
        return [
            Section("Summary", summary),
            Section("Alerts by severity", header=["Severity", "Alerts"],
                    rows=[[s, by.get(s, 0)] for s in
                          ("critical", "high", "medium", "low", "informational")], widths=(3, 1)),
            Section("Cases", header=["Case", "Severity", "Status", "Opened", "Result"],
                    rows=[[f"#{c['number']} {c['title']}", c["severity"], c["status"],
                           c["created_at"], c["resolution"].replace("_", " ")] for c in cases[:30]],
                    widths=(6, 2, 2, 3, 2)),
            Section("What was detected most", header=["Rule", "Alerts"],
                    rows=[[c.name, c.count] for c in r.alerts_by_rule[:8]], widths=(5, 1)),
            Section("Most important assets at risk", header=["Asset", "Owner", "Risk", "Why"],
                    rows=[[a.name, a.owner or "nobody", a.risk_score, "; ".join(a.risk_reasons)]
                          for a in self._riskiest(8)], widths=(3, 2, 1, 6)),
        ]  # fmt: skip

    def _technical(self, time_range: TimeRange) -> list[Section]:
        r = self.soc.report(time_range)
        names = rulebook.techniques()
        found = self.alerts.page(page_size=100, start=time_range.start, end=time_range.end).alerts
        found.sort(key=lambda a: a.risk_score, reverse=True)
        return [
            Section("Figures", header=["Figure", "This period", "Period before"],
                    rows=[[n.replace("_", " "), f.value, f.previous] for n, f in r.figures.items()],
                    widths=(4, 2, 2)),
            Section("Alerts with the highest risk",
                    header=["Alert", "Severity", "Risk", "Status", "First event", "Events"],
                    rows=[[a.title, a.severity, a.risk_score, a.status.replace("_", " "),
                           a.first_seen, a.event_count] for a in found[:50]],
                    widths=(6, 2, 1, 2, 3, 1)),
            Section("Alerts per rule", header=["Rule", "Alerts"],
                    rows=[[c.name, c.count] for c in r.alerts_by_rule], widths=(5, 1)),
            Section("ATT&CK techniques", header=["Technique", "Name", "Alerts"],
                    rows=[[c.name, names[c.name].name if c.name in names else "", c.count]
                          for c in r.techniques], widths=(1, 5, 1)),
            Section("Hosts", header=["Host", "Alerts"],
                    rows=[[c.name, c.count] for c in r.hosts], widths=(5, 1)),
            Section("Users", header=["User", "Alerts"],
                    rows=[[c.name, c.count] for c in r.users], widths=(5, 1)),
            Section("Events per log source", header=["Log source", "Events"],
                    rows=[[c.name, c.count] for c in r.sources], widths=(5, 1)),
        ]  # fmt: skip

    def _compliance(self, time_range: TimeRange) -> list[Section]:
        params = {"start": time_range.start, "end": time_range.end}
        events = f"{self.db.analytics}.security_events"
        period = ("timestamp >= {start:DateTime64(3, 'UTC')} "
                  "AND timestamp < {end:DateTime64(3, 'UTC')}")  # fmt: skip
        sources = self.db.query(
            f"SELECT source_name, count(), min(timestamp), max(timestamp), max(retention_days), "
            f"countIf(parse_status = 'failed') FROM {events} WHERE {period} "
            "GROUP BY source_name ORDER BY source_name LIMIT 200", params,
        ).rows  # fmt: skip
        changes = self.db.query(
            f"SELECT timestamp, host, user, target_user, action FROM {events} WHERE {period} "
            "AND action IN ('account_created', 'account_deleted', 'group_member_added', "
            "'group_member_removed', 'log_cleared', 'logging_disabled') "
            "ORDER BY timestamp DESC LIMIT 200", params,
        ).rows  # fmt: skip
        admins = self.db.query(
            f"SELECT user, count(), uniq(host) FROM {events} WHERE {period} "
            "AND action = 'privilege_use' AND user != '' GROUP BY user "
            "ORDER BY count() DESC LIMIT 50", params,
        ).rows  # fmt: skip
        audit = self.db.query(
            f"SELECT action, outcome, count() FROM {self.db.app}.audit_log WHERE "
            "ts >= {start:DateTime64(3, 'UTC')} AND ts < {end:DateTime64(3, 'UTC')} "
            "GROUP BY action, outcome ORDER BY action LIMIT 200", params, account="rw",
        ).rows  # fmt: skip
        waiting = [a for a in self.alerts.page(page_size=200, status=["new"]).alerts
                   if a.severity in ("critical", "high")]  # fmt: skip
        rules = RuleService(self.db).all()
        return [
            Section("What this report is for", [
                "This report collects facts that auditors usually ask for about logging and "
                "monitoring, for example for ISO/IEC 27001 (logging, monitoring activities), "
                "PCI DSS requirement 10 or the CIS Control for audit logs. It does not say "
                "whether you comply. That needs a person who knows your scope.",
            ]),
            Section("Logs are collected and kept",
                    header=["Log source", "Events", "First", "Last", "Kept, days", "Not parsed"],
                    rows=[list(r) for r in sources], widths=(4, 2, 3, 3, 2, 2)),
            Section("Logs are reviewed", [
                f"{sum(r.is_enabled for r in rules)} detection rules are on.",
                f"{len(waiting)} critical or high alerts have not been looked at yet.",
            ]),
            Section("Changes to accounts, groups and logging",
                    header=["Time", "Host", "By", "Account", "What"],
                    rows=[[t, h, u, x, a.replace("_", " ")] for t, h, u, x, a in changes],
                    widths=(3, 3, 2, 2, 3)),
            Section("Use of higher privileges", header=["User", "Times", "Hosts"],
                    rows=[list(r) for r in admins], widths=(4, 1, 1)),
            Section("Use of this platform", header=["Action", "Outcome", "Times"],
                    rows=[list(r) for r in audit], widths=(4, 2, 1)),
        ]  # fmt: skip

    def _assets(self) -> list[Section]:
        posture = self.assets.posture()
        worst = self.pg.all(
            "SELECT a.name, a.owner, v.cve, v.title, v.cvss::float AS cvss, v.exploited, "
            "v.found_at FROM asset_vulnerabilities v JOIN assets a ON a.id = v.asset_id "
            "WHERE v.status = 'open' AND v.confidence >= 50 "
            "ORDER BY v.exploited DESC, v.cvss DESC, a.criticality DESC, "
            "a.name LIMIT 100"
        )
        return [
            Section("Overview", header=["Figure", "Value"],
                    rows=[[k.replace("_", " "), v] for k, v in posture.items()], widths=(4, 1)),
            Section("Assets with the highest risk",
                    header=["Asset", "Kind", "Owner", "Risk", "Why"],
                    rows=[[a.name, a.kind.replace("_", " "), a.owner or "nobody", a.risk_score,
                           "; ".join(a.risk_reasons)] for a in self._riskiest(25)],
                    widths=(3, 2, 2, 1, 6)),
            Section("Vulnerabilities to fix first",
                    header=["Asset", "Owner", "CVE", "Title", "CVSS", "Used by attackers", "Found"],
                    rows=[[w["name"], w["owner"] or "nobody", w["cve"], w["title"], w["cvss"],
                           "yes" if w["exploited"] else "", w["found_at"]] for w in worst],
                    widths=(3, 2, 3, 5, 1, 2, 3)),
        ]  # fmt: skip

    def _riskiest(self, count: int) -> list[Any]:
        assets = self.assets.page(page_size=200).assets
        return sorted(assets, key=lambda a: a.risk_score, reverse=True)[:count]

    def _cases(self, r: TimeRange) -> list[dict[str, Any]]:
        return self.pg.all(
            "SELECT number, title, severity, status, created_at, resolution FROM cases "
            "WHERE created_at < %(end)s AND (closed_at IS NULL OR closed_at >= %(start)s) "
            "ORDER BY status = 'closed', number DESC LIMIT 500",
            {"start": r.start, "end": r.end},
        )

    @staticmethod
    def case_sections(detail: dict[str, Any], summary: dict[str, Any] | None) -> list[Section]:
        case = detail["case"]
        sections = [Section("Case", header=["", ""], rows=[
            ["Severity", case.severity], ["Risk", case.risk_score], ["Status", case.status],
            ["Result", case.resolution.replace("_", " ") or "open"],
            ["Assigned to", case.assignee or "nobody"], ["Opened", case.created_at],
            ["Closed", case.closed_at or "still open"], ["ATT&CK", case.mitre],
        ], widths=(1, 4))]  # fmt: skip
        if case.description:
            sections.append(Section("Description", [case.description]))
        if summary:
            sections += [
                Section("What was observed", [f"{o['text']} [{', '.join(o['events'])}]"
                                              for o in summary.get("observations", [])]),
                Section("What it may mean, not verified", summary.get("hypotheses", [])),
                Section("Recommended next steps", summary.get("recommendations", [])),
            ]  # fmt: skip
        sections += [
            Section("Timeline", header=["Time", "What", "Events"],
                    rows=[[t["at"], t["title"], t["count"]] for t in detail["timeline"]],
                    widths=(3, 8, 1)),
            Section("Evidence", header=["Added", "Title", "SHA-256 of the record"],
                    rows=[[e["added_at"], e["title"], e["sha256"]] for e in detail["evidence"]],
                    widths=(3, 5, 6)),
            Section("Response actions", header=["Time", "Action", "Target", "Mode", "Status"],
                    rows=[[a["requested_at"], a["kind"].replace("_", " "), a["target"], a["mode"],
                           a["status"].replace("_", " ")] for a in detail["actions"]],
                    widths=(3, 3, 4, 2, 2)),
            Section("History", header=["Time", "Who", "What", "Text"],
                    rows=[[a["ts"], a["actor"], a["kind"].replace("_", " "), a["text"]]
                          for a in detail["activity"]], widths=(3, 3, 2, 6)),
        ]  # fmt: skip
        if case.closing_note:
            sections.insert(1, Section("Conclusion", [case.closing_note]))
        return sections

    # --- storage ---

    def save(self, kind: str, title: str, time_range: TimeRange, sections: Sequence[Section],
             actor: str) -> ReportInfo:  # fmt: skip
        start, end = time_range.start, time_range.end
        subtitle = (
            f"{_printable(start)} to {_printable(end)}. Made {_printable(datetime.now(UTC))} "
            f"for {self.pg.tenant}."
        )
        row = self.pg.one(
            "INSERT INTO reports (kind, title, starts_at, ends_at, created_by, pdf, csv) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) "
            "RETURNING id, kind, title, starts_at, ends_at, created_by, created_at",
            [kind, title, start, end, actor, to_pdf(title, subtitle, sections), to_csv(sections)],
        )
        return ReportInfo(**(row or {}))

    def create(self, kind: Kind, time_range: TimeRange, actor: str) -> ReportInfo:
        if time_range.span > timedelta(days=366):
            raise BadRequestError("A report covers at most one year.")
        return self.save(kind, TITLES[kind], time_range, self.build(kind, time_range), actor)

    def recent(self) -> list[ReportInfo]:
        rows = self.pg.all(
            "SELECT id, kind, title, starts_at, ends_at, created_by, created_at FROM reports "
            "ORDER BY created_at DESC LIMIT 100"
        )
        return [ReportInfo(**r) for r in rows]

    def content(self, report_id: UUID, form: Literal["pdf", "csv"]) -> tuple[str, bytes]:
        row = self.pg.one(
            f"SELECT kind, created_at, {form} AS body FROM reports WHERE id = %s", [report_id]
        )
        if row is None:
            raise NotFoundError("This report does not exist.")
        name = f"orisoc-{row['kind']}-{row['created_at']:%Y-%m-%d}.{form}"
        body = row["body"]
        return name, bytes(body) if form == "pdf" else str(body).encode()

    def delete(self, report_id: UUID) -> None:
        if not self.pg.run("DELETE FROM reports WHERE id = %s", [report_id]):
            raise NotFoundError("This report does not exist.")

    # --- schedules ---

    def schedules(self) -> list[Schedule]:
        rows = self.pg.all(
            "SELECT id, name, kind, period, hour, is_enabled, next_run, updated_by "
            "FROM report_schedules ORDER BY name"
        )
        return [Schedule(**r) for r in rows]

    def save_schedule(self, data: ScheduleInput, actor: str) -> Schedule:
        values = {**data.model_dump(), "next": next_run(data.period, data.hour), "actor": actor}
        self.pg.run(
            "INSERT INTO report_schedules (name, kind, period, hour, is_enabled, next_run, "
            "updated_by) VALUES (%(name)s, %(kind)s, %(period)s, %(hour)s, %(is_enabled)s, "
            "%(next)s, %(actor)s) ON CONFLICT (tenant, name) DO UPDATE SET kind = excluded.kind, "
            "period = excluded.period, hour = excluded.hour, is_enabled = excluded.is_enabled, "
            "next_run = excluded.next_run, updated_by = excluded.updated_by", values,
        )  # fmt: skip
        return next(s for s in self.schedules() if s.name == data.name)

    def delete_schedule(self, schedule_id: UUID) -> None:
        if not self.pg.run("DELETE FROM report_schedules WHERE id = %s", [schedule_id]):
            raise NotFoundError("This schedule does not exist.")

    def run_due(self, now: datetime | None = None) -> list[ReportInfo]:
        now = now or datetime.now(UTC)
        created = []
        for schedule in self.schedules():
            if not schedule.is_enabled or schedule.next_run > now:
                continue
            following = next_run(schedule.period, schedule.hour, now)
            # Claim it first: a report that fails must not be tried again every minute.
            if not self.pg.run(
                "UPDATE report_schedules SET next_run = %s WHERE id = %s AND next_run = %s",
                [following, schedule.id, schedule.next_run],
            ):
                continue
            end = schedule.next_run.replace(minute=0, second=0, microsecond=0)
            period = TimeRange(start=end - timedelta(days=_DAYS[schedule.period]), end=end)
            report = self.create(schedule.kind, period, f"schedule {schedule.name}")
            created.append(report)
            # The link asks for a sign-in, and the page shows only what the reader may see.
            delivery = DeliveryService(self.pg, self.settings)
            link = f"{self.settings.public_url.rstrip('/')}/report"
            delivery.tell_server(
                "report", f"report:{report.id}", f"{report.title} is ready: {link}"
            )
            delivery.queue("report", f"report:{report.id}", f"Report: {report.title}",
                           f"{report.title} is ready.", link="/report")  # fmt: skip
            logger.info("report_created", extra={"schedule": schedule.name, "kind": schedule.kind})
        return created


def next_run(period: str, hour: int, now: datetime | None = None) -> datetime:
    """The next full hour of this schedule: every day, on Mondays, or on the first of the month."""
    now = now or datetime.now(UTC)
    day = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    if day <= now:
        day += timedelta(days=1)
    while (period == "weekly" and day.weekday() != 0) or (period == "monthly" and day.day != 1):
        day += timedelta(days=1)
    return day


def _duration(minutes: float) -> str:
    if minutes < 90:
        return f"{minutes:,.0f} minutes"
    if minutes < 48 * 60:
        return f"{minutes / 60:,.1f} hours"
    return f"{minutes / 1440:,.1f} days"
