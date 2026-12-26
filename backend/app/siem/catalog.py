"""The catalog of integrations: which products OriSOC knows, how they connect, and how far that is
tested. The files are in integrations/.

Usage: python -m app.siem.catalog     check the catalog and print the numbers

An entry says two things that are easily mixed up:

support    native    a parser or an input of OriSOC for this product
           profile   a normalizer profile for this product
           generic   a shared format or protocol, without knowledge of the product
           external  another program has to fetch or send the data
           planned   it does not work yet
verified   real      the product itself, or its free edition, was connected
           simulated a small server or generated packets that behave like it
           samples   lines written after the documentation
           no        nothing was tried
"""

import csv
import re
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path
from string import Template
from typing import Any, Literal, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import REPO_ROOT
from app.core.errors import BadRequestError, NotFoundError
from app.siem.inputs import INPUTS
from app.siem.parsers import REGISTRY
from app.siem.profiles import PROFILES

CATALOG_DIR = REPO_ROOT / "integrations"
Support = Literal["native", "profile", "generic", "external", "planned"]
Verified = Literal["real", "simulated", "samples", "no"]
CATEGORIES = {
    "firewall": "Firewalls", "network": "Network", "endpoint": "Endpoint protection",
    "identity": "Identity", "privileged-access": "Privileged access", "email": "Email",
    "web-proxy": "Web proxies", "waf": "Web application firewalls", "ids": "Intrusion detection",
    "cloud": "Cloud platforms", "saas": "Software as a service", "container": "Containers",
    "virtualization": "Virtualization", "os": "Operating systems", "database": "Databases",
    "storage": "Storage and backup", "dns-dhcp": "DNS and DHCP", "ot": "Industrial networks",
    "data-security": "Data security", "threat-intel": "Threat intelligence",
    "vulnerability": "Vulnerabilities", "monitoring": "Monitoring", "siem-soar": "SIEM and SOAR",
    "application": "Applications", "itsm": "Service management", "other": "Other",
}  # fmt: skip
#: How data gets here: the words of the column "via".
WAYS: dict[str, str] = {
    "syslog": "Syslog over UDP, TCP or TLS", "https": "HTTPS from an agent or forwarder",
    "webhook": "Webhook to a secret address", "rest": "API that OriSOC asks",
    "kafka": "Kafka topic", "nats": "NATS JetStream", "sql": "SQL query",
    "file": "Files in the import folder", "ftp": "Files on an FTP server",
    "flow": "NetFlow, IPFIX or sFlow", "snmp": "SNMP polling", "snmp_trap": "SNMP traps",
    "elasticsearch": "Elasticsearch search", "vmware": "vSphere API",
    "indicators": "Indicator list", "taxii": "STIX/TAXII collection",
    "wec": "Windows Event Collection", "wmi": "WMI",
}  # fmt: skip
#: The input that belongs to a way, and none for what the collector or the API receives.
INPUT_OF = {"rest": "http", "kafka": "kafka", "nats": "nats", "sql": "sql", "file": "folder",
            "ftp": "ftp", "snmp": "snmp", "elasticsearch": "elasticsearch", "vmware": "vmware",
            "indicators": "indicator_list", "taxii": "taxii"}  # fmt: skip
STATUS = {
    "tested": "Fully implemented and tested",
    "limited": "Implemented with limited functionality",
    "generic": "Generic API or protocol-based support",
    "planned": "Planned",
}


class Entry(BaseModel):
    id: str
    vendor: str
    product: str
    category: str
    via: list[str]
    format: str
    normalizers: list[str] = []
    preset: str = ""
    support: Support
    verified: Verified
    status: str = ""
    note: str = ""


class PresetSample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str = ""
    add: dict[str, Any] = {}
    records: list[dict[str, Any]] = []
    text: str = ""
    expect: dict[str, Any] | list[str] = {}


class Preset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9-]+$")
    title: str
    kind: str
    docs: str
    needs: str
    secret: str
    ask: dict[str, str]
    settings: dict[str, Any]
    sample: PresetSample


def slug(*parts: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", " ".join(parts).lower()).strip("-")[:80].strip("-")


def _status(support: str, verified: str, vendor: str) -> str:
    """Only the real software counts as tested, or for an open standard, what follows it."""
    if support in ("native", "profile"):
        standard = vendor in ("Any", "OASIS") and verified == "simulated"
        return "tested" if verified == "real" or standard else "limited"
    return "generic" if support in ("generic", "external") else "planned"


@lru_cache
def load(directory: Path = CATALOG_DIR) -> tuple[Entry, ...]:
    """Raises ValueError with the line that is wrong."""
    entries: dict[str, Entry] = {}
    lines = (directory / "catalog.csv").read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.startswith("#"):
            continue
        cells = [c.strip() for c in next(csv.reader([line], delimiter="|", quoting=csv.QUOTE_NONE))]
        try:
            vendor, product, category, via, form, normalizers, preset, support, verified, note = (
                cells
            )
            entry = Entry(
                id=slug(vendor, product), vendor=vendor, product=product, category=category,
                via=via.split(","), format=form, preset=preset, note=note,
                normalizers=[n.strip() for n in normalizers.split(",") if n.strip()],
                support=support, verified=verified, status=_status(support, verified, vendor),
            )  # fmt: skip
            _check(entry, entries)
        except ValueError as exc:
            raise ValueError(f"catalog.csv, line {number}: {exc}") from exc
        entries[entry.id] = entry
    return tuple(sorted(entries.values(), key=lambda e: (e.vendor.lower(), e.product.lower())))


def _check(entry: Entry, others: dict[str, Entry]) -> None:
    if entry.id in others:
        raise ValueError(f"{entry.id} is there twice")
    if entry.category not in CATEGORIES:
        raise ValueError(f"{entry.category} is not a category")
    if unknown := [w for w in entry.via if w not in WAYS]:
        raise ValueError(f"{unknown[0]} is not a way to connect")
    if unknown := [n for n in entry.normalizers if n not in REGISTRY and n not in PROFILES]:
        raise ValueError(f"{unknown[0]} is not a normalizer")
    if entry.preset and entry.preset not in presets():
        raise ValueError(f"{entry.preset} is not a preset")
    if entry.support == "profile" and not (entry.preset or entry.normalizers):
        raise ValueError("a profile needs a normalizer or a preset")
    if entry.verified == "samples" and not entry.normalizers:
        raise ValueError("samples belong to a normalizer")


@lru_cache
def presets(directory: Path = CATALOG_DIR) -> dict[str, Preset]:
    content = yaml.safe_load((directory / "presets.yml").read_text(encoding="utf-8"))
    found = {}
    for item in content["presets"]:
        preset = Preset.model_validate(item)
        if preset.id in found or preset.kind not in INPUTS:
            raise ValueError(f"presets.yml, {preset.id}: twice, or of an unknown kind")
        found[preset.id] = preset
    return found


def fill(preset: Preset, answers: dict[str, str]) -> dict[str, Any]:
    """The settings of the input. The values go into addresses, so they may hold no separators."""
    if missing := [n for n in preset.ask if not answers.get(n, "").strip()]:
        raise BadRequestError(f"Please answer: {preset.ask[missing[0]]}")
    clean = {n: answers[n].strip() for n in preset.ask}
    for name, value in clean.items():
        if not re.fullmatch(r"[A-Za-z0-9@._+/:$=-]{1,300}", value) or "://" in value:
            raise BadRequestError(f"{preset.ask[name]}: only letters, digits and @ . _ + - / :")
    return _replace(preset.settings, clean)  # type: ignore[no-any-return]


def _replace(value: Any, answers: dict[str, str]) -> Any:
    if isinstance(value, str):
        return Template(value).safe_substitute(answers)
    if isinstance(value, dict):
        return {k: _replace(v, answers) for k, v in value.items()}
    return [_replace(v, answers) for v in value] if isinstance(value, list) else value


def find(entry_id: str) -> Entry:
    if found := next((e for e in load() if e.id == entry_id), None):
        return found
    raise NotFoundError("This integration is not in the catalog.")


def numbers() -> dict[str, Any]:
    entries = load()
    return {
        "entries": len(entries),
        "vendors": len({e.vendor for e in entries}),
        "status": {k: Counter(e.status for e in entries)[k] for k in STATUS},
        "support": {k: Counter(e.support for e in entries)[k] for k in get_args(Support)},
        "verified": {k: Counter(e.verified for e in entries)[k] for k in get_args(Verified)},
        "normalizers": {"built_in": len(REGISTRY), "profiles": len(PROFILES.by_id)},
        "presets": len(presets()),
        "inputs": len(INPUTS),
    }


def main() -> int:
    for name, value in numbers().items():
        print(f"{name:12} {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
