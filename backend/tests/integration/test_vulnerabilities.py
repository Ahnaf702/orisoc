"""Public lists of vulnerabilities and the versions that are installed. The CVE numbers and
products here are invented."""

import gzip
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.core.errors import BadRequestError
from app.siem.vulnerabilities import VulnerabilityService, compare, names, upstream

API = "/api/v1"
Headers = dict[str, str]


def record(
    number: str, product: str = "examplehttpd", vendor: str = "example", **limits: Any
) -> Any:
    status = limits.pop("status", "Analyzed")
    modified = limits.pop("modified", "2026-10-01T00:00:00.000")
    exact = limits.pop("exact", "*")
    return {"cve": {
        "id": number, "vulnStatus": status, "published": "2026-09-01T00:00:00.000",
        "lastModified": modified, "descriptions": [{"lang": "en", "value": f"Text of {number}"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"negate": False, "cpeMatch": [{
            "vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:{exact}:*:*:*:*:*:*:*",
            **limits}]}]}],
    }}  # fmt: skip


def pack(*records: Any) -> bytes:
    return json.dumps({"totalResults": len(records), "vulnerabilities": list(records)}).encode()


@pytest.fixture(autouse=True)
def _clean(services: Services) -> Iterator[None]:
    yield
    for table in ("assets", "cve_records", "cve_feeds"):
        services.pg.run(f"DELETE FROM {table}")


@pytest.mark.parametrize(("a", "b", "order"), [
    ("1.2", "1.2.0", 0), ("1.10", "1.9", 1), ("1.2b", "1.2a", 1), ("1.2a", "1.2", 1),
    ("2.0-rc1", "2.0", -1), ("10.0.19045.1", "10.0.19044.9", 1), ("1.2.3", "1.2.3", 0),
])  # fmt: skip
def test_versions(a: str, b: str, order: int) -> None:
    assert compare(a, b) == order
    assert compare(b, a) == -order


def test_names_and_packages() -> None:
    assert "chrome" in names("Google Chrome 120.0.1 (x64)", "Google LLC")
    assert "examplehttpd" in names("examplehttpd-server", "")
    assert upstream("1:1.1.1f-1ubuntu2.19") == ("1.1.1f", True)
    assert upstream("8.0p1-19.el8_8") == ("8.0p1", True)
    assert upstream("v2.4.1") == ("2.4.1", False)


def asset(client: TestClient, headers: Headers, name: str, *software: tuple[str, str, str]) -> str:
    made = client.post(f"{API}/assets", headers=headers, json={"name": name, "kind": "server"})
    assert made.status_code == 201, made.text
    number = str(made.json()["id"])
    body = [{"name": n, "version": v, "vendor": m} for n, v, m in software]
    sent = client.put(f"{API}/assets/{number}/software", headers=headers, json=body)
    assert sent.status_code in (200, 204), sent.text
    return number


def found(client: TestClient, headers: Headers, number: str) -> dict[str, Any]:
    detail = client.get(f"{API}/assets/{number}", headers=headers).json()
    return {v["cve"]: v for v in detail["vulnerabilities"]}


def test_affected_fixed_unknown_and_withdrawn(
    client: TestClient, as_admin: Headers, as_analyst: Headers, services: Services
) -> None:
    lists: VulnerabilityService = services.vulnerabilities
    old = asset(client, as_admin, "web-old", ("Example examplehttpd", "2.4.1", "Example Inc."))
    new = asset(client, as_admin, "web-new", ("examplehttpd", "2.4.9", "Example"))
    packed = asset(client, as_admin, "web-pkg", ("examplehttpd", "2.4.1-3ubuntu1", ""))
    bare = asset(client, as_admin, "web-bare", ("examplehttpd", "", "Example"))
    other = asset(client, as_admin, "web-other", ("examplehttpd", "2.4.1", "Somebody else"))
    limits = {"versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.5"}
    lists.import_file(gzip.compress(pack(
        record("CVE-2099-0001", **limits), record("CVE-2099-0002", exact="2.4.9"),
        record("CVE-2099-0003", product="otherthing", **limits),
        record("CVE-2099-0004", status="Rejected"),
        record("CVE-2099-0005"),  # every version: too vague
    )), "2099.json.gz")  # fmt: skip
    result = client.post(f"{API}/assets/vulnerability-lists/match", headers=as_analyst).json()
    assert result == {"open": 3, "new": 3, "closed": 0, "without_version": 1}

    one = found(client, as_admin, old)["CVE-2099-0001"]
    assert (one["origin"], one["confidence"], one["status"], one["cvss"]) == (
        "inferred", 80, "open", 9.8)  # fmt: skip
    assert "2.4.1 is installed" in one["evidence"]
    assert "from 2.4.0 before 2.4.5" in one["evidence"]
    assert list(found(client, as_admin, new)) == ["CVE-2099-0002"]
    weak = found(client, as_admin, packed)["CVE-2099-0001"]
    assert weak["confidence"] <= 20
    assert "distribution" in weak["evidence"]
    assert found(client, as_admin, bare) == {}
    assert found(client, as_admin, other) == {}, "the same name from another maker"

    # An update repairs it, and so does a record that was withdrawn.
    client.put(f"{API}/assets/{old}/software", headers=as_admin, json=[
        {"name": "examplehttpd", "version": "2.4.5", "vendor": "Example"}])  # fmt: skip
    lists.import_file(pack(record("CVE-2099-0002", status="Rejected",
                                  modified="2026-11-01T00:00:00.000")), "x.json")  # fmt: skip
    assert lists.match()["closed"] == 2
    assert found(client, as_admin, old)["CVE-2099-0001"]["status"] == "fixed"
    assert found(client, as_admin, new)["CVE-2099-0002"]["status"] == "fixed"
    # An older file does not bring it back.
    lists.import_file(pack(record("CVE-2099-0002", exact="2.4.9")), "old.json")
    assert lists.match()["new"] == 0
    assert found(client, as_admin, new)["CVE-2099-0002"]["status"] == "fixed"
    state = client.get(f"{API}/assets/vulnerability-lists", headers=as_analyst).json()
    assert (state["records"], state["withdrawn"]) == (5, 2)


def test_a_scanner_knows_better(client: TestClient, as_admin: Headers, services: Services) -> None:
    number = asset(client, as_admin, "db-1", ("examplehttpd", "2.4.1", "Example"))
    csv = "asset,cve,title,cvss\ndb-1,CVE-2099-0001,Seen by the scanner,7.5\n"
    sent = client.post(f"{API}/assets/import-vulnerabilities?source=nessus", headers=as_admin,
                       content=csv)  # fmt: skip
    assert sent.json()["created"] == 1, sent.text
    limits = {"versionEndIncluding": "2.4.5"}
    services.vulnerabilities.import_file(pack(record("CVE-2099-0001", **limits)), "a.json")
    services.vulnerabilities.match()
    seen = found(client, as_admin, number)["CVE-2099-0001"]
    assert (seen["origin"], seen["title"], seen["cvss"]) == ("scanner", "Seen by the scanner", 7.5)


def test_changes_are_fetched_in_pages_and_a_failure_is_shown(services: Services) -> None:
    asked: list[httpx.URL] = []
    down = [False]

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url)
        assert request.headers["apiKey"] == "key"
        if down[0]:
            return httpx.Response(503)
        if "exploited" in request.url.path:
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2099-0001"}]})
        first = request.url.params["startIndex"] == "0"
        content = json.loads(pack(record("CVE-2099-0001" if first else "CVE-2099-0002")))
        return httpx.Response(200, json={**content, "totalResults": 2001})

    from pydantic import SecretStr

    settings = services.settings.model_copy(update={
        "cve_feed_url": "https://lists.example/cves", "cve_api_key": SecretStr("key"),
        "exploited_feed_url": "https://lists.example/exploited"})  # fmt: skip
    lists = VulnerabilityService(services.pg, settings, httpx.MockTransport(answer))
    now = datetime.now(UTC)
    lists.refresh(now)
    assert [u.params.get("startIndex") for u in asked] == ["0", "2000", None]
    assert "web" not in str(asked), "nothing about the own systems is asked"
    row = services.pg.one("SELECT exploited FROM cve_records WHERE id = 'CVE-2099-0001'")
    assert row == {"exploited": True}
    asked.clear()
    lists.refresh(now)
    since = str(asked[0].params["lastModStartDate"])
    assert since.startswith(f"{now:%Y-%m-%dT%H:%M}"), "only what changed since"
    down[0] = True
    lists.refresh(now)
    feeds = {f["name"]: f for f in lists.state()["feeds"]}
    assert "503" in feeds["cve"]["problem"]
    assert feeds["cve"]["refreshed_at"], "the last good time stays"


@pytest.mark.parametrize("data", [b"no json", b"[]", b"{}", b'{"vulnerabilities": 5}'])
def test_other_files_are_refused(services: Services, data: bytes) -> None:
    with pytest.raises(BadRequestError):
        services.vulnerabilities.import_file(data, "x")
