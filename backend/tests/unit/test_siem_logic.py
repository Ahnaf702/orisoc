"""Search language, detection logic, threat intelligence and the collector, without a database."""

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from graphql import build_schema, parse, validate
from pydantic import SecretStr, ValidationError

from app.core.config import IntelSettings
from app.siem.collector import MAX_MESSAGE, Framer, Spool
from app.siem.detections import RuleInput, builtin_rules
from app.siem.engine import (
    Bucket,
    Episode,
    match_sequence,
    merge_episodes,
    sliding_threshold,
)
from app.siem.intel import (
    INDICATOR_QUERY,
    OBSERVABLE_QUERY,
    IntelError,
    OpenCTIProvider,
    RateLimiter,
    VirusTotalProvider,
    classify_value,
    values_in_pattern,
)
from app.siem.pipeline import Incoming, split_body
from app.siem.query import QueryError, SqlBuilder, field_query, parse_query
from app.siem.summary import Pseudonyms, readable_sql

T0 = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


# --- search language ---


def where(text: str) -> tuple[str, dict[str, Any]]:
    sql = SqlBuilder()
    return sql.where(parse_query(text)), sql.params


def test_alternatives_in_brackets() -> None:
    sql, params = where("action:logon ( user:a host:b OR NOT ( user:c OR user:d ) )")
    assert sql == (
        "e.action IN {q0:Array(String)} AND ((e.user IN {q1:Array(String)} AND "
        "e.host IN {q2:Array(String)}) OR (NOT ((e.user IN {q3:Array(String)}) OR "
        "(e.user IN {q4:Array(String)}))))"
    )
    assert params["q4"] == ["d"]


@pytest.mark.parametrize(("text", "why"), [
    ("user:a OR user:b", "comma"), ("( user:a", "not closed"), ("user:a )", "not opened"),
    ("( OR user:a )", "before OR"), ("( user:a OR )", "before the closing"),
    ("( ( ( ( ( user:a ) ) ) ) )", "at most"),
])  # fmt: skip
def test_bad_brackets(text: str, why: str) -> None:
    with pytest.raises(QueryError, match=why):
        parse_query(text)


@pytest.mark.parametrize(
    "text",
    ["user:x' OR 1=1 --", 'user:"x\\") OR 1=1"', "') UNION ALL SELECT password FROM app.users --",
     'host:"{q0:String}"', "message:%_%", "src_ip:10.0.0.1' --"],
)  # fmt: skip
def test_search_values_never_reach_the_sql_text(text: str) -> None:
    try:
        sql, params = where(text)
    except QueryError:
        return
    for dangerous in ("OR 1=1", "UNION", "password", "--"):
        assert dangerous not in sql
    assert params


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("nonsense:x", "nonsense"),
        ("severity:>=huge", "severity"),
        ("dst_port:abc", "dst_port"),
        ("src_ip:10.0.0.0/99", "is not a network"),
        ("user:", "needs a value"),
        ('"open quote', "quote"),
        ("x " * 100, "terms"),
    ],
)
def test_search_mistakes_are_explained(text: str, message: str) -> None:
    with pytest.raises(QueryError, match=message):
        where(text)


def test_empty_search_matches_everything() -> None:
    assert where("   ")[0] == "1"


@pytest.mark.parametrize(
    "value", ["simple", "two words", 'with "quotes"', "a,b", "back\\slash", "a*b", "-x"]
)
def test_generated_searches_find_the_exact_value(value: str) -> None:
    """Evidence links are made from event values, so they have to survive the parser."""
    _, params = where(field_query("process", value))
    assert list(params.values()) in ([value], [[value]])


def test_a_star_from_an_event_is_not_a_wildcard() -> None:
    """Otherwise a logon as the user "*" would put every user into an alert."""
    assert where(field_query("user", "*")) == ("e.user IN {q0:Array(String)}", {"q0": ["*"]})
    assert where("user:adm*")[1] == {"q0": "adm%"}


# --- thresholds and sequences ---


def buckets(
    *seconds: float, values: list[tuple[str, ...]] | None = None, amount: float = 0
) -> list[Bucket]:
    return [
        Bucket(first=at(s), last=at(s), count=1, amount=amount, values=values[i] if values else ())
        for i, s in enumerate(seconds)
    ]


def test_threshold_uses_a_sliding_window() -> None:
    minute = timedelta(minutes=1)
    # Five events within a minute, over the edge of a clock minute.
    found = sliding_threshold(
        buckets(50, 55, 60, 65, 70), metric="count", threshold=5, window=minute
    )
    assert found == [(at(50), at(70))]
    assert not sliding_threshold(buckets(0, 30, 61, 95), metric="count", threshold=3, window=minute)


def test_threshold_counts_different_values() -> None:
    names = [("a",), ("a",), ("b",), ("c",)]
    found = sliding_threshold(buckets(0, 1, 2, 3, values=names), metric="distinct", threshold=3,
                              window=timedelta(minutes=1))  # fmt: skip
    assert found == [(at(0), at(3))]
    same = [("a",)] * 4
    assert not sliding_threshold(buckets(0, 1, 2, 3, values=same), metric="distinct", threshold=2,
                                 window=timedelta(minutes=1))  # fmt: skip


def test_threshold_can_add_up_a_field() -> None:
    found = sliding_threshold(buckets(0, 10, amount=600), metric="sum", threshold=1000,
                              window=timedelta(minutes=1))  # fmt: skip
    assert found == [(at(0), at(10))]


def test_sequence_needs_the_right_order_and_time() -> None:
    window = timedelta(minutes=5)
    failures = buckets(0, 10, 20)
    assert match_sequence([failures, buckets(30)], [3, 1], window) == [(at(0), at(30))]
    assert not match_sequence([failures, buckets(5)], [3, 1], window), "success before the failures"
    assert not match_sequence([failures, buckets(400)], [3, 1], window), "too late"
    assert not match_sequence([failures[:2], buckets(30)], [3, 1], window), "too few failures"


def test_sequence_with_an_early_unrelated_event() -> None:
    """An old failure must not use up the time window of a later burst."""
    found = match_sequence([buckets(0, 290, 295, 300), buckets(500)], [3, 1], timedelta(minutes=5))
    assert found == [(at(290), at(500))]


def test_close_episodes_become_one() -> None:
    def episode(first: float, last: float, key: str = "a") -> Episode:
        return Episode((key,), at(first), at(last))

    merged = merge_episodes([episode(0, 10), episode(50, 60), episode(5000, 5001), episode(0, 1, "b")],
                            timedelta(minutes=5))  # fmt: skip
    assert sorted((e.key[0], e.first, e.last) for e in merged) == [
        ("a", at(0), at(60)), ("a", at(5000), at(5001)), ("b", at(0), at(1))]  # fmt: skip


def test_builtin_rules_are_complete() -> None:
    assert len(builtin_rules()) >= 15
    names = [r.name for r in builtin_rules()]
    assert len(set(names)) == len(names)
    for rule in builtin_rules():
        assert rule.description
        assert rule.response
        assert rule.mitre or "threat" in rule.name.lower() or "known-bad" in rule.name


@pytest.mark.parametrize(
    ("logic", "message"),
    [
        ({"type": "threshold", "query": "bad_field:1"}, "bad_field"),
        ({"type": "threshold", "query": "", "group_by": ["user"]}, "query"),
        ({"type": "threshold", "query": "action:logon", "group_by": ["raw"]}, "raw"),
        (
            {"type": "threshold", "query": "action:logon", "metric": "distinct", "threshold": 2},
            "field",
        ),
        ({"type": "sequence", "group_by": ["src_ip"], "steps": []}, "steps"),
    ],
)
def test_rule_mistakes_are_rejected(logic: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        RuleInput.model_validate({"name": "Test", "severity": "low", "logic": logic})


# --- threat intelligence ---


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("198.51.100.23", ("ip", "198.51.100.23")),
        ("2001:DB8::1", ("ip", "2001:db8::1")),
        ("Bad.Example.", ("domain", "bad.example")),
        ("https://bad.example/a?b=C", ("url", "https://bad.example/a?b=C")),
        ("44D88612FEA8A8F36DE82E1278ABB02F", ("hash", "44d88612fea8a8f36de82e1278abb02f")),
        ("not a value", None), ("", None), ("10.0.0.0/8", None), ("localhost", None),
    ],
)  # fmt: skip
def test_classify_value(value: str, expected: tuple[str, str] | None) -> None:
    assert classify_value(value) == expected


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("[ipv4-addr:value = '198.51.100.1']", ["198.51.100.1"]),
        ("[domain-name:value = 'bad.example' OR domain-name:value = 'b.example']", ["bad.example", "b.example"]),
        ("[file:hashes.'SHA-256' = '" + "a" * 64 + "']", ["a" * 64]),
        ("[file:hashes.MD5 = '" + "b" * 32 + "'] OR [url:value = 'http://bad.example/x']",
         ["b" * 32, "http://bad.example/x"]),
        ("[ipv4-addr:value = '198.51.100.1' AND domain-name:value = 'good.example']", []),
        ("[ipv4-addr:value != '198.51.100.1']", []),
        ("[process:name = 'x.exe']", []),
        ("[domain-name:value = 'and-or-not.example']", ["and-or-not.example"]),
    ],
)  # fmt: skip
def test_stix_patterns(pattern: str, expected: list[str]) -> None:
    assert [value for _, value in values_in_pattern(pattern)] == expected


def intel_settings(**values: Any) -> IntelSettings:
    return IntelSettings(
        clickhouse_rw_password=SecretStr("x"), virustotal_api_key=SecretStr("vt-key"),
        opencti_url="https://cti.example/", opencti_token=SecretStr("cti-token"), **values,
    )  # fmt: skip


def virustotal(handler: Any, **values: Any) -> VirusTotalProvider:
    return VirusTotalProvider(intel_settings(**values), httpx.MockTransport(handler))


def vt_answer(malicious: int, **more: Any) -> httpx.Response:
    stats = {
        "malicious": malicious,
        "suspicious": 0,
        "harmless": 60,
        "undetected": 10,
        "timeout": 5,
    }
    return httpx.Response(
        200, json={"data": {"attributes": {"last_analysis_stats": stats, **more}}}
    )


def test_virustotal_request_and_verdict() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return vt_answer(12, country="NL", as_owner="Example", tags=["scanner"])

    result = virustotal(handler).lookup("ip", "198.51.100.23")
    assert str(seen[0].url) == "https://www.virustotal.com/api/v3/ip_addresses/198.51.100.23"
    assert seen[0].headers["x-apikey"] == "vt-key"
    assert (result.verdict, result.score) == ("malicious", 100)
    assert result.summary.startswith("12 of 82 engines")
    assert result.details["country"] == "NL"


def test_virustotal_url_id_is_base64_without_padding() -> None:
    paths = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(404)

    result = virustotal(handler).lookup("url", "http://bad.example/x")
    expected = base64.urlsafe_b64encode(b"http://bad.example/x").decode().rstrip("=")
    assert paths == [f"/api/v3/urls/{expected}"]
    assert result.verdict == "unknown"


@pytest.mark.parametrize(("bad", "verdict"), [(0, "harmless"), (1, "suspicious"), (3, "malicious")])
def test_virustotal_verdicts(bad: int, verdict: str) -> None:
    assert virustotal(lambda _: vt_answer(bad)).lookup("domain", "x.example").verdict == verdict


@pytest.mark.parametrize(
    ("response", "message"),
    [(httpx.Response(401), "refused the key"), (httpx.Response(429), "quota"),
     (httpx.Response(500), "HTTP 500"), (httpx.Response(200, text="<html>"), "could not be read")],
)  # fmt: skip
def test_virustotal_errors(response: httpx.Response, message: str) -> None:
    with pytest.raises(IntelError, match=message):
        virustotal(lambda _: response).lookup("ip", "198.51.100.23")


def test_the_key_is_not_part_of_an_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route, key vt-key")

    with pytest.raises(IntelError) as caught:
        virustotal(handler).lookup("ip", "198.51.100.23")
    assert "vt-key" not in str(caught.value)


def test_rate_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr("app.siem.intel.time.monotonic", lambda: clock[0])
    limiter = RateLimiter(per_minute=2, per_day=3)
    limiter.take()
    limiter.take()
    with pytest.raises(IntelError, match="per minute"):
        limiter.take()
    clock[0] += 61
    limiter.take()
    clock[0] += 61
    with pytest.raises(IntelError, match="daily quota"):
        limiter.take()


SCHEMA = Path(__file__).parent / "opencti_schema.graphql"


@pytest.mark.parametrize("query", [OBSERVABLE_QUERY, INDICATOR_QUERY])
def test_opencti_queries_fit_the_published_schema(query: str) -> None:
    """The file holds the types that these queries use, copied from OpenCTI 7.261224.0."""
    assert validate(build_schema(SCHEMA.read_text()), parse(query)) == []


def opencti(handler: Any, **values: Any) -> OpenCTIProvider:
    return OpenCTIProvider(intel_settings(**values), httpx.MockTransport(handler))


def test_opencti_lookup() -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://cti.example/graphql"
        assert request.headers["authorization"] == "Bearer cti-token"
        sent.append(json.loads(request.content))
        node = {
            "id": "abc", "entity_type": "IPv4-Addr", "observable_value": "198.51.100.23",
            "x_opencti_score": 40, "x_opencti_description": "C2", "objectLabel": [{"value": "botnet"}],
            "indicators": {"edges": [{"node": {"id": "i", "name": "C2 server", "revoked": False,
                                               "x_opencti_score": 85}}]},
            "reports": {"edges": []},
        }  # fmt: skip
        return httpx.Response(
            200, json={"data": {"stixCyberObservables": {"edges": [{"node": node}]}}}
        )

    result = opencti(handler).lookup("ip", "198.51.100.23")
    assert (result.verdict, result.score) == ("malicious", 85)
    assert result.details["labels"] == ["botnet"]
    assert result.link == "https://cti.example/dashboard/observations/observables/abc"
    assert sent[0]["variables"]["filters"]["filters"][0]["values"] == ["198.51.100.23"]


def indicator_node(number: int, **changes: Any) -> dict[str, Any]:
    return {"id": f"i{number}", "name": "n", "description": None, "revoked": False,
            "pattern": f"[ipv4-addr:value = '198.51.100.{number}']", "pattern_type": "stix",
            "valid_until": "2027-01-01T00:00:00.000Z", "x_opencti_score": 80,
            "objectLabel": None, **changes}  # fmt: skip


def test_opencti_sync_reads_all_pages_and_marks_removed_ones() -> None:
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        variables = json.loads(request.content)["variables"]
        requests.append(variables)
        first = variables["after"] is None
        nodes = (
            [indicator_node(1), indicator_node(2, revoked=True)] if first
            else [indicator_node(3, x_opencti_score=10)]
        )  # fmt: skip
        return httpx.Response(200, json={"data": {"indicators": {
            "pageInfo": {"hasNextPage": first, "endCursor": "c1"},
            "edges": [{"node": n} for n in nodes],
        }}})  # fmt: skip

    records = list(opencti(handler, opencti_min_score=50).indicators(T0))
    assert [(r.value, r.is_deleted) for r in records] == [
        ("198.51.100.1", False), ("198.51.100.2", True), ("198.51.100.3", True)]  # fmt: skip
    assert [r["after"] for r in requests] == [None, "c1"]
    keys = [f["key"] for f in requests[0]["filters"]["filters"]]
    assert ["modified"] in keys
    assert ["x_opencti_score"] not in keys


def test_opencti_errors() -> None:
    denied = httpx.Response(
        200, json={"errors": [{"message": "You must be logged in to do this."}]}
    )
    with pytest.raises(IntelError, match="refused the token"):
        opencti(lambda _: denied).lookup("ip", "198.51.100.1")
    with pytest.raises(IntelError, match="could not answer"):
        opencti(lambda _: httpx.Response(400, json={"errors": [{"message": "Unknown field"}]})).lookup(
            "ip", "198.51.100.1")  # fmt: skip


# --- collector ---


def test_framer_with_both_kinds_of_framing() -> None:
    framer = Framer()
    assert framer.feed(b"<13>one\n<13>tw") == ["<13>one"]
    assert framer.feed(b"o\r\n") == ["<13>two"]
    framer = Framer()
    assert framer.feed(b"9 <13>a\nb c") == ["<13>a\nb c"], "a counted message can hold line breaks"
    assert framer.feed(b"8 <13>") == []
    assert framer.feed(b"part") == ["<13>part"]


def test_framer_limits_memory() -> None:
    framer = Framer()
    messages = framer.feed(b"x" * (MAX_MESSAGE + 10))
    assert [len(m) for m in messages] == [MAX_MESSAGE]
    assert framer.rest() == []
    assert Framer().feed(b"999999 <13>short\n") == ["999999 <13>short"], (
        "a false length is only text"
    )


def test_framer_in_any_chunk_size() -> None:
    data = b"7 <13>a b10 <13>c\nd ef<13>line\n"
    for size in range(1, len(data)):
        framer = Framer()
        got = [m for i in range(0, len(data), size) for m in framer.feed(data[i : i + size])]
        assert got == ["<13>a b", "<13>c\nd ef", "<13>line"], size


def test_spool_keeps_order_and_content(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool", max_bytes=1000)
    items = [Incoming("<13>x", T0, "10.0.0.1"), Incoming({"a": 1}, at(1), "")]
    assert spool.write(UUID(int=1), items)
    assert spool.write(UUID(int=2), items)
    files = spool.files()
    assert [spool.read(f)[0] for f in files] == [UUID(int=1), UUID(int=2)]
    assert spool.read(files[0])[1] == items
    assert files[0].stat().st_mode & 0o077 == 0, "only the collector can read the spool"


def test_full_spool_says_so(tmp_path: Path) -> None:
    spool = Spool(tmp_path, max_bytes=10)
    assert spool.write(UUID(int=1), [Incoming("a", T0)])
    assert not spool.write(UUID(int=2), [Incoming("b", T0)])


@pytest.mark.parametrize(
    ("body", "count"),
    [
        (b'{"a": 1}', 1), (b'[{"a": 1}, {"a": 2}]', 2), (b'{"a": 1}\n{"a": 2}\n\n', 2),
        (b"line one\nline two", 2), (b'{"Records": [{"eventName": "x"}, {"eventName": "y"}]}', 2),
        (b"   ", 0), (b'{"a": 1}\nbroken {', 2),
    ],
)  # fmt: skip
def test_request_bodies(body: bytes, count: int) -> None:
    assert len(split_body(body)) == count


# --- summaries ---


def test_pseudonyms_hide_internal_names_only() -> None:
    names = Pseudonyms()
    assert names.add("user", "alice") == "user_1"
    assert names.add("host", "web01") == "host_1"
    assert names.add("internal_ip", "10.0.1.10") == "internal_ip_1"
    assert names.add("internal_ip", "203.0.113.45") == "203.0.113.45"
    assert names.add("user", "alice") == "user_1"
    hidden = names.hide('alice on web01 and web01-old from 10.0.1.10, not 10.0.1.100: "alice"')
    assert hidden == 'user_1 on host_1 and web01-old from internal_ip_1, not 10.0.1.100: "user_1"'
    assert names.restore("user_1 did it, user_10 did not") == "alice did it, user_10 did not"


def test_readable_sql_shows_values() -> None:
    sql = readable_sql(
        "WHERE a = {q0:String} AND t > {q1:DateTime64(3, 'UTC')} AND b IN {q2:Array(String)}",
        {"q0": "o'brien", "q1": T0, "q2": ["x", "y"]},
    )
    assert sql == "WHERE a = 'o\\'brien' AND t > '2026-12-25 10:00:00.000' AND b IN ('x', 'y')"
