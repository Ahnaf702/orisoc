"""The universal connector for web APIs: logins, pages, time windows, limits and mapping."""

import json
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from app.api.deps import Services
from app.siem.inputs import INPUTS, InputError
from tests.integration.conftest import count

NOW = datetime.now(UTC).replace(microsecond=0)


class Api(BaseHTTPRequestHandler):
    """A small product with an API. Every test says how it answers."""

    answer: Any = None
    calls: list[dict[str, Any]] = []

    def do_GET(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        parts = urlsplit(self.path)
        call = {"path": parts.path, "query": {k: v[0] for k, v in parse_qs(parts.query).items()},
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": self.rfile.read(length).decode(), "method": self.command}  # fmt: skip
        Api.calls.append(call)
        status, headers, body = Api.answer(call)
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def server() -> Iterator[str]:
    running = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=running.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{running.server_port}"
    running.shutdown()


@pytest.fixture
def api(server: str) -> str:
    Api.calls = []
    return server


def event(number: int) -> dict[str, Any]:
    return {"id": number, "actor": {"login": f"u{number}"}, "ip": "203.0.113.7", "kind": "LOGIN",
            "ok": number % 2 == 0, "at": (NOW - timedelta(minutes=30 - number)).isoformat()}  # fmt: skip


COMMON: dict[str, Any] = {
    "auth_file": "token",
    "id_field": "id",
    "requests_per_minute": 6000,
    "retries": 0,
}


def test_every_kind_of_page(services: Services, make: Any, api: str) -> None:
    pages = [[event(0), event(1)], [event(2), event(3)], [event(4)]]

    def next_url(call: dict[str, Any]) -> Any:
        page = int(call["query"].get("p", 0))
        more = {"next": f"{api}/events?p={page + 1}"} if page < 2 else {}
        return 200, {}, {"data": pages[page], **more}

    def link_header(call: dict[str, Any]) -> Any:
        page = int(call["query"].get("p", 0))
        links = {"Link": f'<{api}/events?p={page + 1}>; rel="next"'} if page < 2 else {}
        return 200, links, pages[page]

    def cursor(call: dict[str, Any]) -> Any:
        page = int(call["query"].get("after", "c0")[1:])
        return (
            200,
            {},
            {"items": pages[page], "meta": {"cursor": f"c{page + 1}" if page < 2 else None}},
        )

    def number(call: dict[str, Any]) -> Any:
        page = int(call["query"]["page"])
        return 200, {}, {"items": pages[page - 1] if page <= 3 else []}

    def offset(call: dict[str, Any]) -> Any:
        flat = [e for page in pages for e in page]
        start = int(json.loads(call["body"])["from"])
        return 200, {}, {"result": {"hits": flat[start : start + 2]}}

    cases: list[tuple[Any, dict[str, Any]]] = [
        (next_url, {"pagination": "next_url", "next_path": "next", "items": "data"}),
        (link_header, {"pagination": "link_header"}),
        (cursor, {"pagination": "cursor", "next_path": "$.meta.cursor", "page_param": "after", "items": "items"}),
        (number, {"pagination": "page", "page_param": "page", "items": "items"}),
        (offset, {"pagination": "offset", "page_param": "from", "items": "result.hits", "method": "POST",
                  "body": '{"from": {offset}, "size": 2}'}),
    ]  # fmt: skip
    for answer, settings in cases:
        Api.answer = staticmethod(answer)
        runner = make("http", url=f"{api}/events", **COMMON, **settings)
        runner.step()
        runner.step()
        assert count(services, runner.name) == 5, settings["pagination"]


def test_a_next_page_on_another_server_is_not_opened(make: Any, api: str) -> None:
    Api.answer = staticmethod(
        lambda call: (200, {}, {"data": [event(1)], "next": "http://evil.example/x"})
    )
    runner = make(
        "http", url=f"{api}/events", items="data", pagination="next_url", next_path="next", **COMMON
    )
    with pytest.raises(InputError, match="another server"):
        runner.step()


def test_logins(make: Any, api: str) -> None:
    def seen(**settings: Any) -> dict[str, Any]:
        Api.answer = staticmethod(lambda call: (200, {}, []))
        make("http", url=f"{api}/events", **{**COMMON, **settings}).step()
        return Api.calls[-1]

    assert seen()["headers"]["authorization"] == "Bearer good"
    assert seen(auth_header="X-Api-Key")["headers"]["x-api-key"] == "Bearer good"
    assert seen(auth="basic", username="me")["headers"]["authorization"].startswith("Basic bWU6")
    assert seen(auth="query", auth_param="key")["query"] == {"key": "Bearer good"}
    assert "authorization" not in seen(auth="none")["headers"]


def test_oauth_token_is_renewed(services: Services, make: Any, api: str) -> None:
    valid = {"token": "t1"}

    def answer(call: dict[str, Any]) -> Any:
        if call["path"] == "/token":
            assert "grant_type=client_credentials" in call["body"]
            assert "client_id=app" in call["body"]
            return 200, {}, {"access_token": valid["token"], "expires_in": 3600}
        if call["headers"].get("authorization") != f"Bearer {valid['token']}":
            return 401, {}, {}
        return 200, {}, [event(1)]

    Api.answer = staticmethod(answer)
    runner = make("http", url=f"{api}/events", auth="oauth2", token_url=f"{api}/token", client_id="app",
                  **{**COMMON, "retries": 1})  # fmt: skip
    runner.step()
    runner.step()
    assert [c["path"] for c in Api.calls] == ["/token", "/events", "/events"], "one token for both"
    valid["token"] = "t2"  # withdrawn at the server
    runner.step()
    assert count(services, runner.name) == 1


def test_only_what_is_new_is_asked_for(make: Any, api: str) -> None:
    Api.answer = staticmethod(lambda call: (200, {}, [event(1), event(2)]))
    runner = make("http", url=f"{api}/events", params={"since": "{since}", "until": "{until}"},
                  time_field="at", time_format="epoch", overlap_seconds=10, start_minutes=120, **COMMON)  # fmt: skip
    runner.step()
    runner.step()
    first, second = (int(c["query"]["since"]) for c in Api.calls)
    assert abs(first - (time.time() - 7200)) < 30
    assert second == int(datetime.fromisoformat(event(2)["at"]).timestamp()) - 10


def test_pauses_repeats_and_kinds_of_errors(make: Any, api: str) -> None:
    replies = [(503, {}, ""), (429, {"Retry-After": "1"}, ""), (200, {}, [event(1)])]
    Api.answer = staticmethod(lambda call: replies[len(Api.calls) - 1])
    runner = make("http", url=f"{api}/events", **{**COMMON, "retries": 3})
    started = time.monotonic()
    runner.step()
    assert len(Api.calls) == 3
    assert time.monotonic() - started >= 2

    for status, body, kind in (
        (401, "", "auth"), (404, "", "api"), (200, "no json", "data"), (200, {"a": 1}, "data"),
        (200, [{"x": 1}], "data"),
    ):  # fmt: skip
        Api.answer = staticmethod(lambda call, reply=(status, {}, body): reply)
        with pytest.raises(InputError) as caught:
            make("http", url=f"{api}/events", **COMMON).step()
        assert caught.value.kind == kind, (status, body)
        assert "good" not in str(caught.value)
    Api.answer = staticmethod(lambda call: (429, {"Retry-After": "900"}, ""))
    with pytest.raises(InputError) as caught:
        make("http", url=f"{api}/events", **{**COMMON, "retries": 3}).step()
    assert caught.value.retry_after == 900


def test_fields_are_mapped_without_a_parser(services: Services, make: Any, api: str) -> None:
    broken = {"id": 9, "kind": "LOGIN", "at": NOW.isoformat()}
    Api.answer = staticmethod(lambda call: (200, {}, [event(1), event(2), broken]))
    runner = make(
        "http", url=f"{api}/events", source_type="acme_portal", time_field="at",
        fields={"user": "actor.login", "src_ip": "ip", "event_code": "kind", "outcome": "ok"},
        constants={"category": "authentication", "action": "logon", "vendor": "Acme"},
        value_map={"outcome": {"True": "success", "False": "failure"}},
        required=["actor.login"], **COMMON,
    )  # fmt: skip
    runner.step()
    rows = services.db.query(
        "SELECT source_type, vendor, action, outcome, user, src_ip, timestamp "
        f"FROM {services.db.analytics}.security_events WHERE source_name = {{n:String}} ORDER BY user",
        {"n": runner.name},
    ).rows  # fmt: skip
    assert [r[:6] for r in rows] == [
        ("acme_portal", "Acme", "logon", "failure", "u1", "203.0.113.7"),
        ("acme_portal", "Acme", "logon", "success", "u2", "203.0.113.7"),
    ]
    assert rows[0][6] == datetime.fromisoformat(event(1)["at"])
    problem = services.pg.one(
        "SELECT kind, message FROM integration_log WHERE subject = %s", [runner.name]
    )
    assert problem == {
        "kind": "data",
        "message": "1 records were left out: a required field is missing.",
    }


@pytest.mark.parametrize(
    ("settings", "problem"),
    [
        ({"auth": "basic"}, "also needs username"),
        ({"pagination": "cursor"}, "also needs next_path"),
        ({"headers": {"Authorization": "x"}}, "credential"),
        ({"method": "POST", "body": "{nope"}, "not valid JSON"),
        ({"body": "{}"}, "method POST"),
        ({"fields": {"nonsense": "a"}}, "unknown field nonsense"),
        ({"items": "a[?(@.x)]"}, "items"),
    ],
)
def test_wrong_settings_are_explained(settings: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValueError, match="(?s)" + problem.replace("(", r"\(")):
        INPUTS["http"].Settings.model_validate({"url": "https://api.example.com/x", **settings})
