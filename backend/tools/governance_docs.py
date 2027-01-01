"""Documents about control, audit and reporting, written from the same files that the program reads.

They are part of `python -m tools.generate_docs`, and the pipeline fails when one is out of date.
"""

# ruff: noqa: E501  (the sentences of the documents)

from collections import Counter
from collections.abc import Callable

from app.compliance.packs import controls, packs, programs
from app.compliance.populations import POPULATIONS
from app.core.config import REPO_ROOT
from app.reporting.catalog import templates
from app.reporting.datasets import DATASETS
from app.reporting.metrics import WORK, dictionary, version
from app.services.access import WITHIN_A_SCOPE
from app.services.roles import TEMPLATES
from app.services.sign_in import ONLY_PEOPLE
from app.services.users import PERMISSIONS, ROLE_PERMISSIONS

NOTE = "<!-- Written by backend/tools/governance_docs.py. Do not edit. -->\n\n"
# Outputs that the brief asks for and that OriSOC can fill only in part. The reason is the note of the template.
PARTIAL = {
    "business-impact": "Money and customers that were lost are not in OriSOC",
    "budget": "Staff, licences and hardware are not in OriSOC",
    "training-gaps": "Shows slow and corrected work. Who needs training is a judgment of people",
    "correspondence": "Letters that were written outside OriSOC are missing",
    "configuration-drift": "Only the configuration of OriSOC. Other systems need their own tools",
    "model-drift": "A change of accepted drafts is a sign and no proof. There is no fixed set of questions that runs by itself",
    "abstentions": "Counted from answers that failed or named no source. Models do not report it in one way",
    "contract-exclusions": "The text of contracts is not in OriSOC",
    "cost-allocation": "Shares of use. Prices of the contract are not in OriSOC",
    "build-provenance": "The signed list is made with a release and is a file beside it",
}


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _table(head: list[str], rows: list[list[object]]) -> list[str]:
    return [
        "| " + " | ".join(head) + " |",
        "|" + "---|" * len(head),
        *("| " + " | ".join(_cell(c) for c in row) + " |" for row in rows),
        "",
    ]


def coverage() -> str:
    """A row for every audit step and every report that was asked for."""
    lines = ["# Audits and reports: what is there", "", NOTE.strip(), "",
             "One row for each step of the 13 audit programs, and one for each named report. *Implemented* means that OriSOC collects the "
             "population or the figures itself, and that a test reads them. *Partial* means that a part of the evidence is outside OriSOC, and the "
             "row says which. A report whose source is missing says so, and never shows a zero for it.", "",
             "Nothing here was checked by an auditor or an authority. The tests use invented data.", ""]  # fmt: skip
    steps: list[list[object]] = []
    for program in programs().values():
        for step in program.steps:
            known = POPULATIONS.get(step.population) if step.population else None
            steps.append([program.title, step.title, "Implemented" if known else "Partial",
                          f"`{step.population}`: {known.title}" if known else "No list in OriSOC. The auditor asks for it, and keeps it as evidence",
                          ", ".join(step.controls), known.includes if known else "The paper, the request and the review are in OriSOC, the evidence is not"])  # fmt: skip
    outputs: list[list[object]] = []
    for template in templates().values():
        if template.is_pack:
            continue
        sets = [p.dataset for p in template.parts if p.dataset]
        figures = [m for p in template.parts for m in p.metrics]
        sources = sorted(
            {DATASETS[d].source for d in sets if DATASETS[d].source}
            | ({"Metric dictionary"} if figures else set())
        )
        name = template.id.rpartition("/")[2]
        limits = [PARTIAL.get(name, "")] + [
            DATASETS[d].limits for d in dict.fromkeys(sets) if DATASETS[d].limits
        ]
        outputs.append([template.audience_title, f"{template.title}<br>{template.title_bn}", "Partial" if name in PARTIAL else "Implemented",
                        f"`{template.id}`", ", ".join([f"`{d}`" for d in dict.fromkeys(sets)] + [f"`{m}`" for m in dict.fromkeys(figures)]),
                        ", ".join(sources), ", ".join(f"`{n}`" for n in sorted({r for d in sets for r in DATASETS[d].needs} | {r for m in figures for r in WORK[m][0]})),
                        " ".join(x if x.endswith(".") else f"{x}." for x in limits if x)])  # fmt: skip
    lines += _table(["Asked for", "Rows", "Implemented", "Partial"], [
        ["Steps of audits", len(steps), *(Counter(s[2] for s in steps)[k] for k in ("Implemented", "Partial"))],
        ["Named reports", len(outputs), *(Counter(o[2] for o in outputs)[k] for k in ("Implemented", "Partial"))]])  # fmt: skip
    lines += ["Where the code is:", "",
              "* Audits: `compliance/programs.yml`, `backend/app/compliance/audits.py`, `backend/app/compliance/populations.py`. Test: "
              "`backend/tests/integration/test_compliance.py::test_an_audit_from_its_plan_to_its_end`. Every population is read by `test_every_population_can_be_read`.",
              "* Reports: `reporting/templates.yml`, `backend/app/reporting/datasets.py`, `backend/app/reporting/engine.py`. Each row is made by "
              "`backend/tests/integration/test_reporting.py::test_every_named_report_can_be_made`, and each list is read by `test_every_dataset_can_be_read`.",
              "", "## Audits", ""]  # fmt: skip
    lines += _table(
        ["Domain", "Step", "State", "Everything to choose from", "Controls", "Limits"], steps
    )
    lines += ["## Reports", ""]
    lines += _table(
        [
            "Audience",
            "Report",
            "State",
            "Template",
            "Lists and metrics",
            "Sources",
            "Rights",
            "Limits",
        ],
        outputs,
    )
    return "\n".join(lines)


def metric_dictionary() -> str:
    lines = ["# Metric dictionary", "", NOTE.strip(), "", f"Version {version()}. Every figure of a board and of a report comes from here, "
             "so the same name is always counted the same way. What cannot be known is unknown, and never zero.", ""]  # fmt: skip
    rows: list[list[object]] = []
    for m in dictionary().values():
        rows.append([f"{m.title}<br>`{m.id}`", f"{m.numerator} ÷ {m.denominator}" if m.numerator else m.formula, m.unit, "working time" if m.clock == "business" else m.clock,
                     m.population, m.exclude, ", ".join(m.aggregation), ", ".join(f"`{f}`" for f in m.fields), m.owner])  # fmt: skip
    return "\n".join(
        lines
        + _table(
            [
                "Metric",
                "Formula",
                "Unit",
                "Clock",
                "What is counted",
                "Left out",
                "Given as",
                "Fields",
                "Owner",
            ],
            rows,
        )
    )


def control_catalog() -> str:
    known = {i.id: i for p in packs() for i in p.instruments}
    used: dict[str, set[str]] = {}
    for item in known.values():
        for clause in item.clauses:
            for control in clause.controls:
                used.setdefault(control, set()).add(item.name)
    lines = ["# Controls and obligations", "", NOTE.strip(), "",
             "The packs are proposals. Nothing of them is in force before two people of your organization approved it, and a clause that we could not read "
             "at its publisher needs a note of the person who read it. This is no legal advice.", "", "## Controls", ""]  # fmt: skip
    lines += _table(["Control", "Purpose", "Kind", "How", "Valid for", "Target", "Names it"], [
        [f"**{c.id}** {c.title}{' (critical)' if c.critical else ''}", c.purpose, c.kind, c.nature, f"{c.valid_days} days", "a person judges" if c.target is None else f"{c.target:g} %",
         ", ".join(sorted(used.get(c.id, set()))) or "no pack"] for c in controls().values()])  # fmt: skip
    states = Counter(i.checked for i in known.values())
    lines += ["## Obligations", "", f"{len(known)} instruments in {len(packs())} packs with {sum(len(i.clauses) for i in known.values())} clauses. "
              f"{states['publisher']} were checked at their publisher, {states['secondary']} only in another source, and {states['none']} could not be checked. An instrument without clauses stands "
              "here so that somebody can decide about it. Its text is not in OriSOC.", ""]  # fmt: skip
    words = {"publisher": "at the publisher", "secondary": "in another source", "none": "**not checked**"}  # fmt: skip
    for pack in packs():
        lines += [f"### {pack.title}", ""]
        lines += _table(["Instrument", "Issuer", "Kind", "Clauses", "In force", "Checked", "Note"], [
            [f"[{i.name}]({i.url}) {i.edition}", i.issuer, i.authority, len(i.clauses), i.effective or i.published or "", words[i.checked] + (f", {i.checked_at}" if i.checked_at else ""), " ".join(x for x in (i.published_note, i.transition, i.note) if x)]
            for i in pack.instruments])  # fmt: skip
    return "\n".join(lines)


def access_matrix() -> str:
    """Every right of every role, and what limits a right further."""
    built_in = {n: set(r) for n, r in ROLE_PERMISSIONS.items()}
    lines = ["# Who may do what", "", NOTE.strip(), "",
             "Everything that is not allowed here is refused, by the server and not only by the web app. A right opens a kind of work. Which data somebody sees "
             "with it is limited further:", ""]  # fmt: skip
    lines += _table(["Limited by", "How", "Where", "Test"], [
        ["Tenant", "Rows of another tenant do not exist for a session. Each tenant has its own tables for events", "`postgres/migrations`, `backend/app/core/clickhouse.py`", "`test_tenants.py`, `test_another_tenant_sees_nothing`"],
        ["Log source, and with it its systems", "A scope names the sources. Somebody with a scope loses everything that could show other data: " + ", ".join(f"`{p}`" for p in sorted(set(PERMISSIONS) - set(WITHIN_A_SCOPE) - set(ONLY_PEOPLE))[:12]) + " and more", "`backend/app/services/access.py`", "`test_access.py`"],
        ["Field", "A scope hides fields in searches, exports, samples and answers", "`backend/app/services/access.py`", "`test_access.py`"],
        ["Case", "A group for a case: others do not learn that it exists, also not in a count or a report", "`backend/app/core/postgres.py`", "`test_a_case_of_a_closed_group_is_in_no_report_of_others`"],
        ["Board", "Look, change, share and take out are separate. Data come with the rights of the person who looks", "`backend/app/siem/console_boards.py`", "`test_a_shared_board_gives_no_rights_to_data`"],
        ["Action", "A list of protected targets, and a second person for everything that is not a simulation", "`backend/app/siem/response.py`", "`test_operations.py`"],
        ["Time", "Rights for a time end by themselves. A change of rights counts at once", "`backend/app/services/access.py`", "`test_access.py`"],
        ["Programs", "A token never has: " + ", ".join(f"`{p}`" for p in sorted(ONLY_PEOPLE)), "`backend/app/services/sign_in.py`", "`test_sign_in.py`"],
    ])  # fmt: skip
    lines += ["## Roles that come with OriSOC", ""]
    names = ["viewer", "analyst", "admin", "auditor"]
    lines += _table(
        ["Right", *names],
        [[f"`{p}`", *("yes" if p in built_in[n] else "" for n in names)] for p in PERMISSIONS],
    )
    lines += ["`tenants:manage` belongs to administrators of the first tenant only. `restricted:read` belongs to nobody until an own role names it. The role `auditor` works only while an audit names the person.", "",
              "## Templates for own roles", "", "Administrators choose one under Admin, Roles, and change it. Nothing of them is there before that.", ""]  # fmt: skip
    for name, (text, rights) in TEMPLATES.items():
        lines.append(
            f"* **{name.replace('-', ' ')}**: {text} {', '.join(f'`{r}`' for r in sorted(rights))}"
        )
    return "\n".join(lines) + "\n"


DOCUMENTS: dict[str, Callable[[], str]] = {
    "AUDIT_AND_REPORT_COVERAGE.md": coverage,
    "METRIC_DICTIONARY.md": metric_dictionary,
    "CONTROL_CATALOG.md": control_catalog,
    "ACCESS_MATRIX.md": access_matrix,
}


def outdated() -> list[tuple[str, str]]:
    found = []
    for name, build in DOCUMENTS.items():
        path, text = REPO_ROOT / "docs" / name, build().rstrip() + "\n"
        if not path.exists() or path.read_text("utf-8") != text:
            found.append((name, text))
    return found
