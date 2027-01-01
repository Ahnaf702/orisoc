"""One snapshot in every format. All of them print the same rows and the same totals.

Values come from logs, so they are never trusted: HTML is escaped and has no script, spreadsheets
get text instead of formulas, and every format replaces characters that do not print.
"""

import csv
import html
import io
import json
import re
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from app.reporting.catalog import Language, words
from app.reporting.catalog import values as known_values
from app.reporting.metrics import dictionary
from app.services.csv_export import safe_cell
from app.siem.reports import FONTS

Form = Literal["pdf", "csv", "xlsx", "docx", "html", "json", "zip"]
TYPES: dict[str, str] = {
    "pdf": "application/pdf", "csv": "text/csv; charset=utf-8", "json": "application/json", "zip": "application/zip", "html": "text/html; charset=utf-8",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}  # fmt: skip
_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
# States that are shown in the language of the report. Everything else in a table is data.
VALUES = frozenset(known_values())


@dataclass
class Head:
    """What can change after the snapshot: the state of the report and who decided about it."""

    run_id: str
    status: str
    revision: int
    made_by: str
    made_at: datetime
    sha256: str
    reviewed_by: str = ""
    approved_by: str = ""
    corrects: str = ""
    why: str = ""
    language: Language = "en"
    watermark: str = ""
    narrative: dict[str, Any] | None = None


class Words:
    def __init__(self, language: Language) -> None:
        self.language = language
        self.known = words() if language == "bn" else {}

    def __call__(self, text: str) -> str:
        return self.known.get(text, text)

    def title(self, item: dict[str, Any]) -> str:
        return (
            str(item.get("title_bn") or self(item["title"]))
            if self.language == "bn"
            else str(item["title"])
        )


def printable(value: Any) -> str:
    """As people read it. A number of a case or an id is never changed."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:,.1f}" if abs(value) < 1e15 else f"{value:.3g}"
    if isinstance(value, list):
        return ", ".join(printable(v) for v in value)
    if isinstance(value, dict):
        return ", ".join(f"{k}: {printable(v)}" for k, v in value.items())
    text = str(value)
    if _TIME.match(text):
        return datetime.fromisoformat(text).strftime("%d %b %Y, %H:%M UTC")
    return "".join(c if c.isprintable() or c == "\n" else " " for c in text)


def figure(metric: str, value: Any) -> str:
    if value is None:
        return ""
    unit = dictionary()[metric].unit
    if unit == "percent":
        return f"{value:.1f} %"
    if unit == "minutes":
        return f"{value:,.1f}"
    if unit == "bytes":
        for name in ("bytes", "KB", "MB", "GB", "TB"):
            if abs(value) < 1000 or name == "TB":
                return f"{value:,.1f} {name}" if name != "bytes" else f"{value:,.0f} bytes"
            value /= 1000
    return f"{value:,.2f}" if unit == "money" else f"{value:,.0f}"


def metric_rows(part: dict[str, Any], t: Words) -> tuple[list[str], list[list[str]]]:
    """Figures as a table, with what stayed out of each one."""
    header = [
        t("Figure"),
        t("Value"),
        t("Before"),
        t("Mean"),
        t("95 of 100 within"),
        t("Working time"),
        t("Not in it"),
    ]
    rows = []
    for value in part["values"]:
        about = dictionary()[value["id"]]
        name = t(about.title) + (f", {t('minutes')}" if about.unit == "minutes" else "")
        main = {"unknown": t("unknown"), "denied": t("no right to see it")}.get(
            value["status"], figure(value["id"], value["value"])
        )
        if value["status"] == "ok" and value.get("denominator") and about.unit == "percent":
            main += f" ({value['numerator']:,.0f} / {value['denominator']:,.0f})"
        beside = "; ".join(
            f"{k.replace('_', ' ')}: {v:,.0f}" for k, v in value["beside"].items() if v
        )
        rows.append([name, main, figure(value["id"], value["before"]), figure(value["id"], value["mean"]), figure(value["id"], value["p95"]),
                     figure(value["id"], value["business_median"]), " ".join(x for x in (value["note"], beside) if x)])  # fmt: skip
    keep = [i for i in range(len(header)) if i < 2 or any(r[i] for r in rows)]
    return [header[i] for i in keep], [[r[i] for i in keep] for r in rows]


def about_lines(doc: dict[str, Any], head: Head, t: Words) -> list[tuple[str, str]]:
    coverage = doc["coverage"]
    lines = [
        (t("Period"), f"{printable(doc['from'])} - {printable(doc['to'])}"), (t("Status"), f"{t(head.status)}, {t(doc['class'])}"),
        (t("Made"), f"{printable(head.made_at.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ'))}, {t('by')}: {head.made_by}"),
        (t("Snapshot"), printable(doc["snapshot_at"])), (t("Template"), f"{doc['template']}, {doc['template_version']}, {doc['dictionary_version']}"),
        (t("Run"), f"{head.run_id}, {t('Revision')} {head.revision}"), ("SHA-256", head.sha256),
        (t("Coverage of the sources"), coverage["text"]),
    ]  # fmt: skip
    if head.corrects:
        lines.append((t("Corrects"), f"{head.corrects}: {head.why}"))
    if head.reviewed_by:
        lines.append((t("reviewed"), head.reviewed_by))
    if head.approved_by:
        lines.append((t("final"), head.approved_by))
    lines += [(t("Not in this report"), x) for x in doc["excluded"]]
    return lines


def _narrative(head: Head, t: Words) -> tuple[str, list[str]] | None:
    if not head.narrative or not head.narrative["sentences"]:
        return None
    n = head.narrative
    label = (
        (
            "Written by a language model and checked by a person"
            if n.get("checked_by")
            else "Draft of a language model that nobody checked yet"
        )
        if n["by"] != "OriSOC"
        else ""
    )
    return t(label) if label else "", [
        f"{s['text']} [{', '.join(s['cites'])}]" for s in n["sentences"]
    ]


def _bars(rows: list[list[Any]]) -> tuple[list[str], list[float]]:
    """The first column and the first number of a table."""
    if not rows:
        return [], []
    place = next(
        (
            i
            for i, v in enumerate(rows[0])
            if i and isinstance(v, int | float) and not isinstance(v, bool)
        ),
        None,
    )
    if place is None:
        return [], []
    good = [(printable(r[0]), float(r[place] or 0)) for r in rows]
    return [g[0] for g in good], [g[1] for g in good]


# --- PDF ------------------------------------------------------------------------------------------


class _Pdf(FPDF):
    def __init__(self, doc: dict[str, Any], head: Head, t: Words) -> None:
        super().__init__(format="A4")
        self.doc, self.head_, self.t = doc, head, t
        self.add_font("body", "", FONTS / "DejaVuSans.ttf")
        self.add_font("body", "B", FONTS / "DejaVuSans-Bold.ttf")
        self.add_font("bengali", "", FONTS / "NotoSansBengali.ttf")
        self.add_font("bengali", "B", FONTS / "NotoSansBengali-Bold.ttf")
        self.face = "bengali" if t.language == "bn" else "body"
        self.set_fallback_fonts(
            ["body" if self.face == "bengali" else "bengali"], exact_match=False
        )
        # Without it the signs of Bengali stand in the wrong order.
        self.set_text_shaping(use_shaping_engine=True)
        self.set_auto_page_break(True, margin=18)
        self.set_margins(16, 20, 16)
        self.set_title(t.title(doc))
        self.set_creator("OriSOC")
        self.set_lang("bn-BD" if t.language == "bn" else "en")
        self.set_creation_date(head.made_at)  # the same report gives the same file
        self.brand = tuple(int(doc["brand"]["color"][i : i + 2], 16) for i in (1, 3, 5))

    def header(self) -> None:
        with self.local_context(fill_color=self.brand):
            self.rect(0, 0, self.w, 11, style="F")
        self.set_xy(16, 2.6)
        self.set_font(self.face, "B", 8.5)
        self.set_text_color(255)
        self.cell(0, 6, self.doc["brand"]["name"] or "OriSOC")
        self.set_xy(16, 2.6)
        self.cell(0, 6, f"{self.t(self.doc['class'])}, {self.t(self.head_.status)}", align="R")
        self.set_text_color(0)
        if self.head_.watermark:
            self.set_font(self.face, "", 7)
            self.set_text_color(140)
            self.set_xy(16, 12)
            self.cell(0, 4, self.head_.watermark, align="C")
            self.set_text_color(0)
        self.set_y(20)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font(self.face, "", 7)
        self.set_text_color(90)
        self.cell(
            0,
            5,
            f"{self.doc['brand']['footer'] or self.t.title(self.doc)[:70]}   {self.head_.run_id[:8]}",
        )
        self.cell(0, 5, f"{self.page_no()} / {{nb}}", align="R")
        self.set_text_color(0)

    def line_(
        self, text: str, size: float = 9, style: Literal["", "B"] = "", height: float = 5
    ) -> None:
        self.set_font(self.face, style, size)
        self.multi_cell(0, height, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def _widths(self, rows: list[list[str]]) -> tuple[float, ...]:
        """Every column holds its longest word, and long texts share what is left."""
        words, whole = [], []
        for column in zip(*rows, strict=True):
            self.set_font(self.face, "B", 7.5)
            head = [self.get_string_width(w) for w in column[0].split()] or [0.0]
            self.set_font(self.face, "", 7.5)
            size = {w: self.get_string_width(w) for text in column[1:] for w in text.split()}
            words.append(min(34.0, max([*head, *size.values()])) + 2.6)
            lines = [sum(size[w] + 0.8 for w in text.split()) for text in column[1:]]
            whole.append(max([sum(head), *(min(n, 90.0) for n in lines)]) + 2.6)
        free = self.epw - sum(words)
        if free <= 0:  # more than a page holds: every column gets its share, and long words break
            return tuple(w * self.epw / sum(words) for w in words)
        more = [max(0.0, n - w) for n, w in zip(whole, words, strict=True)]
        share = min(1.0, free / sum(more)) if sum(more) else 0.0
        rest = (free - share * sum(more)) / len(words)
        return tuple(w + share * m + rest for w, m in zip(words, more, strict=True))

    def grid(self, header: list[str], rows: list[list[str]]) -> None:
        self.set_font(self.face, "", 7.5)
        # Words of a state are in the language of the report. Names and texts stay as they are.
        rows = [[(self.t(v) if v in VALUES else v)[:700] for v in row] for row in rows]
        widths = self._widths([header, *rows[:200]])
        with self.table(
            col_widths=widths,
            line_height=4.2,
            text_align="LEFT",
            borders_layout="HORIZONTAL_LINES",
            padding=0.7,
        ) as table:
            for values in [header, *rows]:
                row = table.row()
                for value in values:
                    row.cell(value)

    def bars(self, names: list[str], values: list[float]) -> None:
        top = max(values) or 1
        if self.get_y() + 5.2 * min(len(names), 12) > 270:
            self.add_page()
        self.set_font(self.face, "", 7.5)
        for name, value in list(zip(names, values, strict=True))[:30]:
            y = self.get_y()
            self.cell(48, 4.6, name[:34])
            # Only for this bar: a table below takes the color that it finds for its cells.
            with self.local_context(fill_color=self.brand):
                self.rect(66, y + 0.8, max(0.4, 100 * value / top), 3, style="F")
            self.set_xy(168, y)
            self.cell(0, 4.6, f"{value:,.0f}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1)


def to_pdf(doc: dict[str, Any], head: Head) -> bytes:
    t = Words(head.language)
    pdf = _Pdf(doc, head, t)
    pdf.add_page()
    pdf.line_(t.title(doc), 18, "B", 9)
    pdf.ln(1)
    for name, text in about_lines(doc, head, t):
        pdf.line_(f"{name}: {text}", 7.5, height=4)
    pdf.line_(t("All times are in UTC."), 7.5, height=4)
    if told := _narrative(head, t):
        pdf.ln(3)
        pdf.line_(t("Summary"), 12, "B", 7)
        if told[0]:
            pdf.line_(told[0], 8, "B")
        for sentence in told[1]:
            pdf.line_(sentence)
    for part in doc["parts"]:
        if part["kind"] == "page":
            pdf.add_page()
            continue
        pdf.ln(3)
        if pdf.get_y() > 250:
            pdf.add_page()
        if part["title"]:
            pdf.line_(f"{t.title(part)}  [{part['ref']}]", 11.5, "B", 7)
        if part["kind"] == "text":
            pdf.line_(printable(part["text"]))
        elif part["kind"] == "metrics":
            pdf.grid(*metric_rows(part, t))
        elif part["kind"] == "chart":
            pdf.bars(*_bars(part["rows"]))
        else:
            if part["note"]:
                pdf.line_(
                    (
                        f"{t('Not known')}: "
                        if part["status"] in ("unknown", "denied", "failed")
                        else ""
                    )
                    + t(part["note"]),
                    8,
                )
            if part["rows"]:
                pdf.grid(
                    [t(c) for c in part["columns"]],
                    [[printable(v) for v in r] for r in part["rows"]],
                )
    return bytes(pdf.output())


# --- text formats ---------------------------------------------------------------------------------


def to_csv(doc: dict[str, Any], head: Head) -> bytes:
    t, out = Words(head.language), io.StringIO()
    writer = csv.writer(out)

    def write(values: list[Any]) -> None:
        writer.writerow(
            [safe_cell("; ".join(map(printable, v)) if isinstance(v, list) else v) for v in values]
        )

    write([t.title(doc)])
    for line in about_lines(doc, head, t):
        write(list(line))
    if told := _narrative(head, t):
        write([])
        write([t("Summary"), told[0]])
        for sentence in told[1]:
            write([sentence])
    for part in doc["parts"]:
        if part["kind"] in ("page", "chart"):
            continue
        write([])
        write([t.title(part), part["ref"]])
        if part["kind"] == "text":
            write([part["text"]])
        elif part["kind"] == "metrics":
            header, rows = metric_rows(part, t)
            for row in [header, *rows]:
                write(list(row))
        else:
            if part["note"]:
                write([t(part["note"])])
            write([t(c) for c in part["columns"]])
            for row in part["rows"]:
                write(row)
    # With the mark of its encoding, so that spreadsheets show Bengali.
    return b"\xef\xbb\xbf" + out.getvalue().encode()


def to_json(doc: dict[str, Any], head: Head) -> bytes:
    about = {"run_id": head.run_id, "status": head.status, "revision": head.revision, "sha256_of_snapshot": head.sha256, "made_by": head.made_by,
             "made_at": head.made_at.isoformat(), "reviewed_by": head.reviewed_by, "approved_by": head.approved_by, "corrects": head.corrects, "why": head.why,
             "narrative": head.narrative}  # fmt: skip
    return json.dumps({"report": about, "snapshot": doc}, ensure_ascii=False, indent=1).encode()


_CSS = """:root{color-scheme:light}body{font:15px/1.5 "Noto Sans","Noto Sans Bengali",system-ui,sans-serif;color:#102a43;background:#fff;margin:0}
header{background:BRAND;color:#fff;padding:20px 28px}header h1{margin:0;font-size:26px}main{padding:16px 28px;max-width:1200px;margin:auto}
h2{font-size:18px;margin:28px 0 6px}dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 14px;font-size:13px;overflow-wrap:anywhere}dt{font-weight:600}dd{margin:0}
.wide{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #bcccdc;vertical-align:top;overflow-wrap:anywhere}
th{background:#e6f4fb}.note{font-size:13px;color:#334e68}.bar{display:grid;grid-template-columns:14rem 1fr 5rem;gap:8px;align-items:center;font-size:13px}
.bar i{display:block;height:12px;background:BRAND;border-radius:0 3px 3px 0;min-width:2px}footer{padding:14px 28px;font-size:12px;color:#334e68}
@media print{header{print-color-adjust:exact;-webkit-print-color-adjust:exact}tr{break-inside:avoid}thead{display:table-header-group}}@media(max-width:600px){.bar{grid-template-columns:8rem 1fr 4rem}main,header{padding:14px}}"""


def to_html(doc: dict[str, Any], head: Head) -> bytes:
    t, e = Words(head.language), lambda value: html.escape(printable(value))
    out = [f'<!DOCTYPE html><html lang="{head.language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           # No script, no form and nothing from outside, even if a value could get past the escaping.
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
           f"<title>{e(t.title(doc))}</title><style>{_CSS.replace('BRAND', doc['brand']['color'])}</style></head><body>"
           f"<header><div>{e(doc['brand']['name'] or 'OriSOC')}</div><h1>{e(t.title(doc))}</h1><div>{e(t(doc['class']))}, {e(t(head.status))}</div></header><main>"]  # fmt: skip
    if head.watermark:
        out.append(f'<p class="note">{e(head.watermark)}</p>')
    out.append(
        "<dl>"
        + "".join(f"<dt>{e(a)}</dt><dd>{e(b)}</dd>" for a, b in about_lines(doc, head, t))
        + "</dl>"
    )

    def grid(caption: str, header: list[str], rows: list[list[Any]]) -> str:
        head_ = "".join(f'<th scope="col">{e(c)}</th>' for c in header)
        body = "".join(
            "<tr>"
            + "".join(f"<td>{e(t(v) if isinstance(v, str) and v in VALUES else v)}</td>" for v in r)
            + "</tr>"
            for r in rows
        )
        return f'<div class="wide"><table aria-label="{e(caption)}"><thead><tr>{head_}</tr></thead><tbody>{body}</tbody></table></div>'

    if told := _narrative(head, t):
        out.append(
            f"<h2>{e(t('Summary'))}</h2>"
            + (f"<p><strong>{e(told[0])}</strong></p>" if told[0] else "")
            + "".join(f"<p>{e(s)}</p>" for s in told[1])
        )
    for part in doc["parts"]:
        if part["kind"] == "page":
            continue
        if part["title"]:
            out.append(
                f'<h2 id="{e(part["ref"])}">{e(t.title(part))} <small>[{e(part["ref"])}]</small></h2>'
            )
        if part["kind"] == "text":
            out.append("".join(f"<p>{e(line)}</p>" for line in part["text"].split("\n")))
        elif part["kind"] == "metrics":
            header, rows = metric_rows(part, t)
            out.append(grid(t.title(part), header, list(rows)))
        elif part["kind"] == "chart":
            names, values = _bars(part["rows"])
            top = max(values, default=0) or 1
            out += [
                f'<div class="bar"><span>{e(n)}</span><i style="width:{100 * v / top:.1f}%"></i><span>{v:,.0f}</span></div>'
                for n, v in zip(names, values, strict=True)
            ]
        else:
            if part["note"]:
                known = part["status"] not in ("unknown", "denied", "failed")
                out.append(
                    f'<p class="note">{"" if known else e(t("Not known")) + ": "}{e(t(part["note"]))}</p>'
                )
            if part["rows"]:
                out.append(grid(t.title(part), [t(c) for c in part["columns"]], part["rows"]))
    out.append(
        f"</main><footer>{e(doc['brand']['footer'])} {e(t('All times are in UTC.'))} {e(head.run_id)}</footer></body></html>"
    )
    return "".join(out).encode()


# --- office formats -------------------------------------------------------------------------------

_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _office(value: Any) -> str:
    return _ILLEGAL.sub(" ", printable(value))


def to_xlsx(doc: dict[str, Any], head: Head) -> bytes:
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill

    t, book = Words(head.language), Workbook(write_only=True)
    bold, white = Font(bold=True), Font(bold=True, color="FFFFFF")
    fill, wrap = (
        PatternFill("solid", fgColor=doc["brand"]["color"][1:]),
        Alignment(wrap_text=True, vertical="top"),
    )
    names: set[str] = set()

    def sheet(title: str, widths: list[int]) -> Any:
        base = re.sub(r"[\[\]:*?/\\']", " ", title).strip()[:27] or "Sheet"
        name, number = base, 1
        while name.lower() in names:
            number += 1
            name = f"{base} {number}"
        names.add(name.lower())
        made = book.create_sheet(name)
        made.freeze_panes = "A2"
        for index, width in enumerate(widths):
            made.column_dimensions[chr(65 + index)].width = width
        return made

    def cell(at: Any, value: Any, **style: Any) -> Any:
        # Numbers stay numbers. Everything else is text, also when it begins with "=".
        number = isinstance(value, int | float) and not isinstance(value, bool)
        made = WriteOnlyCell(at, value=value if number else _office(value)[:32_000])
        if not number:
            made.data_type = "s"
            made.quotePrefix = str(value or "").startswith(("=", "+", "-", "@"))
        made.alignment = wrap
        for key, what in style.items():
            setattr(made, key, what)
        return made

    first = sheet(t("About this report"), [34, 110])
    first.append(
        [
            cell(first, t.title(doc), font=white, fill=fill),
            cell(first, doc["brand"]["name"] or "OriSOC", font=white, fill=fill),
        ]
    )
    for name, text in about_lines(doc, head, t):
        first.append([cell(first, name, font=bold), cell(first, text)])
    if told := _narrative(head, t):
        for index, sentence in enumerate([told[0], *told[1]]):
            first.append([cell(first, t("Summary") if not index else ""), cell(first, sentence)])
    for part in doc["parts"]:
        if part["kind"] in ("page", "chart"):
            continue
        if part["kind"] == "text":
            first.append(
                [cell(first, t.title(part) or t("Remarks"), font=bold), cell(first, part["text"])]
            )
            continue
        header, rows = (
            metric_rows(part, t)
            if part["kind"] == "metrics"
            else ([t(c) for c in part["columns"]], part["rows"])
        )
        made = sheet(
            f"{part['ref']} {t.title(part)}",
            [
                max(
                    12,
                    min(
                        60,
                        2 + max([len(str(header[i])), *(len(printable(r[i])) for r in rows[:50])]),
                    ),
                )
                for i in range(len(header))
            ],
        )
        made.append([cell(made, h, font=white, fill=fill) for h in header])
        for row in rows:
            made.append([cell(made, v) for v in row])
        if part.get("note"):
            made.append([])
            made.append([cell(made, t(part["note"]))])
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()


def to_docx(doc: dict[str, Any], head: Head) -> bytes:
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.oxml.ns import qn
    from docx.oxml.parser import OxmlElement
    from docx.shared import Pt, RGBColor

    t, paper = Words(head.language), Document()
    section = paper.sections[0]
    section.orientation, section.page_width, section.page_height = (
        WD_ORIENT.LANDSCAPE,
        section.page_height,
        section.page_width,
    )
    normal = paper.styles["Normal"]
    normal.font.name, normal.font.size = "Noto Sans", Pt(10)
    fonts = normal.element.get_or_add_rPr().get_or_add_rFonts()
    fonts.set(qn("w:cs"), "Nirmala UI")  # the font for Bengali that Windows has
    color = RGBColor.from_string(doc["brand"]["color"][1:].upper())
    paper.core_properties.title, paper.core_properties.author = t.title(doc), "OriSOC"
    section.header.paragraphs[
        0
    ].text = f"{doc['brand']['name'] or 'OriSOC'}   {t(doc['class'])}, {t(head.status)}   {_office(head.watermark)}"
    section.footer.paragraphs[0].text = f"{doc['brand']['footer']} {head.run_id}"

    def heading(text: str, level: int) -> None:
        made = paper.add_heading(level=level)
        run = made.add_run(_office(text))
        run.font.color.rgb = color

    def grid(header: list[str], rows: list[list[Any]]) -> None:
        table = paper.add_table(rows=1, cols=len(header))
        table.style = "Light Grid Accent 1"
        mark = OxmlElement("w:tblHeader")  # the header stands on every page
        mark.set(qn("w:val"), "true")
        table.rows[0]._tr.get_or_add_trPr().append(mark)
        for i, name in enumerate(header):
            table.rows[0].cells[i].text = name
        for row in rows:
            cells = table.add_row().cells
            for i, value in enumerate(row):
                cells[i].text = _office(
                    t(value) if isinstance(value, str) and value in VALUES else value
                )[:2000]
        for row_ in table.rows:
            for cell in row_.cells:
                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.font.size = Pt(8)

    heading(t.title(doc), 0)
    for name, text in about_lines(doc, head, t):
        line = paper.add_paragraph()
        line.add_run(f"{name}: ").bold = True
        line.add_run(_office(text))
        line.paragraph_format.space_after = Pt(0)
    if told := _narrative(head, t):
        heading(t("Summary"), 1)
        if told[0]:
            paper.add_paragraph().add_run(told[0]).bold = True
        for sentence in told[1]:
            paper.add_paragraph(_office(sentence))
    for part in doc["parts"]:
        if part["kind"] == "page":
            paper.add_page_break()
            continue
        if part["kind"] == "chart":
            continue  # its table says the same
        if part["title"]:
            heading(f"{t.title(part)}  [{part['ref']}]", 1)
        if part["kind"] == "text":
            paper.add_paragraph(_office(part["text"]))
        elif part["kind"] == "metrics":
            header, rows = metric_rows(part, t)
            grid(header, list(rows))
        else:
            if part["note"]:
                known = part["status"] not in ("unknown", "denied", "failed")
                paper.add_paragraph(
                    ("" if known else f"{t('Not known')}: ") + _office(t(part["note"]))
                )
            if part["rows"]:
                # Word becomes slow with thousands of rows. The whole table is in the other formats.
                grid([t(c) for c in part["columns"]], part["rows"][:500])
                if len(part["rows"]) > 500:
                    paper.add_paragraph(f"500 / {len(part['rows']):,}. XLSX, CSV, JSON.")
    out = io.BytesIO()
    paper.save(out)
    return out.getvalue()


MAKERS: dict[str, Callable[[dict[str, Any], Head], bytes]] = {
    "pdf": to_pdf,
    "csv": to_csv,
    "json": to_json,
    "html": to_html,
    "xlsx": to_xlsx,
    "docx": to_docx,
}


def to_zip(
    doc: dict[str, Any],
    head: Head,
    sign: Callable[[dict[str, bytes], dict[str, Any]], dict[str, bytes]],
) -> bytes:
    """Every format and the snapshot, with a signed list of sums. `scripts/verify_evidence.py` checks it."""
    files = {f"report.{form}": make(doc, head) for form, make in MAKERS.items()}
    files["HOW_TO_CHECK.txt"] = (
        b"python3 verify_evidence.py THIS_FILE.zip --key PUBLIC_KEY\n\nGet the public key from somebody you trust, not from this file. The program is in the folder\n"
        b"scripts of OriSOC and needs nothing else. It says whether a file was changed after the signature.\nIt does not say whether the content is right.\n")  # fmt: skip
    files |= sign(files, {"kind": "report", "run_id": head.run_id, "revision": head.revision, "snapshot_sha256": head.sha256, "time_zone": "UTC",
                          "metrics_version": doc["dictionary_version"], "template": f"{doc['template']} {doc['template_version']}",
                          "not_in_it": doc["excluded"]})  # fmt: skip
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return out.getvalue()
