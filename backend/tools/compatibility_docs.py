"""docs/COMPATIBILITY_MATRIX.md: what each normalizer reads, and what proves it.

Everything in the table is counted by running the sample records through the real pipeline, so a
field stands there only when a record filled it.
"""

# ruff: noqa: E501

from collections import defaultdict
from datetime import UTC, datetime
from uuid import UUID

from app.siem import catalog
from app.siem.parsers.base import REGISTRY
from app.siem.pipeline import Incoming, Pipeline, Source
from app.siem.profiles import PROFILES
from app.siem.schema import COLUMNS

NAME = "COMPATIBILITY_MATRIX.md"
NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
# Without these, many rules have nothing to work with.
WANTED = ("action", "outcome", "user", "host", "src_ip", "dst_ip")
# What the pipeline adds to every record, whatever it says.
OURS = {
    "event_id", "received_at", "ingested_at", "timestamp", "raw", "message", "source_type", "source_name", "collector", "category",
    "vendor", "product", "severity", "fields", "parse_status", "retention_days", "host_ip",
}  # fmt: skip
BEST = ("samples", "simulated", "real")
_PROOF = {
    "real": "The running product",
    "simulated": "A simulated server",
    "samples": "Records after the documentation",
}
HEAD = """# Compatibility matrix

<!-- Written by backend/tools/compatibility_docs.py. Do not edit. -->

What each normalizer of this release reads. The program ran the sample records of each one through the real pipeline and wrote down what came out. So "filled" means that a record
filled it, and not that every record of your product will.

- **This is no list of proven connections.** The column "Lines come from" says what stands behind a row. The [vendor catalog](VENDOR_CATALOG.md) has all products, also those without a row here.
- **Releases.** Nobody gave us records with the release of a product, except where a container is named in the [test report](TEST_REPORT.md). So no row promises one. Check yours with
  [New sources](LOG_SOURCE_ONBOARDING.md#3-connect-it): it shows within a minute which fields your release fills.
- **Rights.** Reading an API needs an account that can only read the log. The steps of each preset under **Integrations → Catalog** name the scope or role.
- **Not filled** names those of `action`, `outcome`, `user`, `host`, `src_ip` and `dst_ip` that no sample filled. Some products never have them: a DNS server knows no user. Rules that need such a field stay silent
  for this source, and **Detections → ATT&CK coverage** shows which.
- **Speed.** The parsers were measured together and not one by one: see the [benchmark](BENCHMARK.md).
- **Anything else** comes in through CEF, LEEF, JSON, key-value or syslog and is searchable at once. [Your own parser](PARSER_KIT.md) gives its fields the right names.
"""


def _rows(lines: list[str | dict[str, object]], name: str) -> list[dict[str, object]]:
    pipeline = Pipeline("docs")
    # Built-in parsers are named, because the sample of one can be read by a general one too.
    source = Source("Docs", parser=name) if name in REGISTRY else Source("Docs")
    found = []
    for line in lines:
        item = Incoming(line.strip("\n") if isinstance(line, str) else line, NOW, "192.0.2.1", source)  # fmt: skip
        row = pipeline.process([item], UUID(int=0)).rows[0]
        found.append(dict(zip(COLUMNS, row, strict=True)))
    return found


def _line(name: str, title: str, lines: list[str | dict[str, object]], proof: str, version: int, via: list[str]) -> str:  # fmt: skip
    rows = _rows(lines, name)
    events = sorted({f"{r['category']}: {r['action']}" if r["action"] else str(r["category"]) for r in rows})  # fmt: skip
    filled = {k for r in rows for k, v in r.items() if k not in OURS and v not in (None, "", 0, "unknown", "0.0.0.0", "::")}  # noqa: S104 # fmt: skip
    missing = [f for f in WANTED if f not in filled]
    cells = [f"`{name}`", title, ", ".join(via) or "any", ", ".join(events), ", ".join(f"`{f}`" for f in sorted(filled)) or "none",
             ", ".join(f"`{f}`" for f in missing) or "all filled", str(len(lines)), proof, str(version)]  # fmt: skip
    return "| " + " | ".join(" ".join(c.split()).replace("|", "\\|") for c in cells) + " |"


def document() -> str:
    ways: dict[str, set[str]] = defaultdict(set)
    proofs: dict[str, str] = {}
    for entry in catalog.load():
        for name in entry.normalizers:
            ways[name] |= set(entry.via)
            # The best that stands behind any product of this format
            if entry.verified in BEST and BEST.index(entry.verified) >= BEST.index(
                proofs.get(name, "samples")
            ):
                proofs[name] = entry.verified
    head = ["| Normalizer | Reads | Comes by | Kinds of events in the samples | Filled | Not filled | Samples | Lines come from | Revision |",
            "|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
    built_in = [
        _line(p.name, p.title, [p.sample], _PROOF[proofs.get(p.name, "samples")], p.version, sorted(ways[p.name]))
        for p in sorted(REGISTRY.values(), key=lambda p: p.name)
    ]  # fmt: skip
    profiles = [
        _line(p.id, p.title, [s.line for s in p.samples], _PROOF["real" if p.verified == "real" else "samples"], p.version, sorted(ways[p.id]))
        for p in sorted((x.profile for x in PROFILES.by_id.values()), key=lambda p: p.id)
    ]  # fmt: skip
    return "\n".join([
        HEAD, f"## Built-in parsers ({len(built_in)})", "", "One sample of each is shown here. Their tests have more.", "", *head, *built_in, "",
        f"## Profiles ({len(profiles)})", "", *head, *profiles, "",
    ])  # fmt: skip
