"""The catalog of integrations and its presets."""

import json
import re
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.core.errors import BadRequestError
from app.siem import json_path
from app.siem.catalog import CATEGORIES, WAYS, Preset, fill, find, load, numbers, presets
from app.siem.inputs import INPUTS, Setup
from app.siem.inputs.runner import preview, source_of
from app.siem.intel import classify_network, classify_value
from app.siem.parsers import REGISTRY
from app.siem.pipeline import Pipeline
from app.siem.profiles import PROFILES

ENTRIES = load()


def test_the_catalog_is_large_and_honest() -> None:
    found = numbers()
    assert found["entries"] >= 350
    assert found["support"]["generic"] > found["verified"]["real"], "nobody tested everything"
    for entry in ENTRIES:
        if entry.support in ("generic", "external", "planned"):
            assert entry.status in ("generic", "planned"), entry.id
        if entry.support == "external":
            assert entry.note or entry.normalizers, f"{entry.id}: say what is needed"
        if entry.preset:
            assert entry.verified in ("simulated", "samples"), entry.id


REQUESTED = """Absolute, AhnLab, Aruba, Avigilon, Ayehu, Barracuda Networks, BeyondTrust, Bloombase, BMC,
Brinqa, Broadcom, Check Point, Cisco, Citrix, Claroty, CloudPassage, Corvil, Cribl, CrowdStrike,
CyberArk, Deep Instinct, Delinea, Edge Technologies, Eltex, ESET, F5, FireEye, Forcepoint, Fortinet,
Gigamon, Huawei, IBM, Ideco, Illumio, Imperva, IntraLinks, Juniper Networks, Kemp Technologies, Kerio,
Lieberman Software, MariaDB, Microsoft, MikroTik, Minerva Labs, NetIQ, NETSCOUT, Netskope, NIKSUN,
Oracle, PagerDuty, Palo Alto Networks, Penta Security, Proofpoint, Radware, Recorded Future,
ReversingLabs, SaltPoint, SentinelOne, SonicWall, Sophos, ThreatConnect, ThreatQuotient, Trend Micro,
Trustwave, VMware, Vormetric, WatchGuard, Windchill, Zettaset, Zscaler"""


@pytest.mark.parametrize("vendor", [v.strip() for v in REQUESTED.replace("\n", " ").split(",")])
def test_every_requested_vendor_is_there(vendor: str) -> None:
    assert any(e.vendor == vendor for e in ENTRIES)


def test_every_normalizer_and_preset_is_in_the_catalog() -> None:
    used = {n for e in ENTRIES for n in e.normalizers}
    assert set(PROFILES) - used == set()
    assert set(presets()) - {e.preset for e in ENTRIES} == set()
    assert {w for e in ENTRIES for w in e.via} == set(WAYS)
    assert {e.category for e in ENTRIES} == set(CATEGORIES)


def test_unknown_entries_and_missing_answers() -> None:
    with pytest.raises(Exception, match="not in the catalog"):
        find("nothing")
    okta = presets()["okta-system-log"]
    with pytest.raises(BadRequestError, match="Please answer"):
        fill(okta, {})
    for bad in ("corp.okta.com/x?y", "a b", "https://corp.okta.com", 'x"y'):
        with pytest.raises(BadRequestError, match="only letters"):
            fill(okta, {"domain": bad})
    assert fill(okta, {"domain": "corp.okta.com"})["url"] == "https://corp.okta.com/api/v1/logs"


# --- every preset against a server that answers like the product -----------------------------


class Vendor(BaseHTTPRequestHandler):
    records: list[dict[str, Any]] = []
    place = ""
    calls: list[dict[str, Any]] = []

    def do_GET(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.calls.append({"path": self.path, "body": body, "headers": dict(self.headers)})
        answer: Any = self.records
        if "token" in self.path and "grant_type" in body:
            answer = {"access_token": "short-lived", "expires_in": 3600}
        else:
            for step in reversed(json_path.parse(self.place)):
                answer = {step: answer}
        data = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def vendor() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), Vendor)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _local(value: Any, address: str) -> Any:
    """The same addresses, but at the small server."""
    return re.sub(r"^https://[^/]+", address, value) if isinstance(value, str) else value


def _sample(preset: Preset) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    sample = preset.sample
    if not sample.profile:
        assert isinstance(sample.expect, dict)
        return sample.records, sample.expect
    if sample.profile in REGISTRY:
        return [{**json.loads(REGISTRY[sample.profile].sample), **sample.add}], {
            "source_type": sample.profile
        }
    first = PROFILES.by_id[sample.profile].profile.samples[0]
    assert isinstance(first.line, dict)
    return [{**first.line, **sample.add}], first.expect


@pytest.mark.parametrize("name", sorted(p.id for p in presets().values() if p.kind == "http"))
def test_web_preset(name: str, vendor: str, tmp_path: Path) -> None:
    preset = presets()[name]
    answers = {key: f"answer{i}" for i, key in enumerate(preset.ask)}
    settings = fill(preset, answers)
    assert "${" not in json.dumps(settings)
    assert settings["url"].startswith("https://")
    for key in ("url", "token_url"):
        settings[key] = _local(settings.get(key, ""), vendor)
    settings["auth_file"] = "secret"
    (tmp_path / "default").mkdir()
    (tmp_path / "default" / "secret").write_text("the-secret")
    records, expected = _sample(preset)
    Vendor.records, Vendor.place, Vendor.calls = records, settings.get("items", ""), []
    cls = INPUTS["http"]
    ready = cls.Settings.model_validate({**settings, "retries": 0, "requests_per_minute": 6000})
    fetched = cls(ready, Setup(tmp_path, tmp_path, "default", httpx.Client(timeout=5))).fetch({})
    assert len(fetched.records) == len(records)

    class Runtime:
        pipeline = Pipeline("test")

    row = preview(fetched.records, source_of("Test", ready, Runtime()), Runtime())[0]  # type: ignore[arg-type]
    assert {k: row.get(k) for k in expected} == expected
    asked = json.dumps(Vendor.calls)
    assert "{since}" not in asked
    assert "{until}" not in asked
    sent = Vendor.calls[0]["body"] + str(Vendor.calls[-1]["headers"])
    assert "the-secret" in sent or "short-lived" in sent or "Basic " in sent, "a login is sent"
    if ready.pagination in ("cursor", "page", "offset"):
        assert ready.page_param


@pytest.mark.parametrize(
    "name", sorted(p.id for p in presets().values() if p.kind == "indicator_list")
)
def test_list_preset(name: str) -> None:
    preset = presets()[name]
    cls = INPUTS["indicator_list"]
    ready = cls.Settings.model_validate(fill(preset, {}))
    client = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text=preset.sample.text))
    )
    found = cls(ready, Setup(Path(), Path(), "default", client)).fetch({}).records
    values = [classify_value(str(v)) or classify_network(str(v)) for v in found]
    assert [v[1] for v in values if v] == [str(e) for e in preset.sample.expect]


def test_sql_preset() -> None:
    preset = presets()["oracle-unified-audit"]
    answers = {"host": "db1", "service": "ORCL", "username": "reader"}
    assert INPUTS["sql"].Settings.model_validate(fill(preset, answers))


def test_the_demo_names_entries_of_the_catalog() -> None:
    from app.siem.demo import SOURCES

    for source in SOURCES:
        assert not source.integration or catalog.find(source.integration)
