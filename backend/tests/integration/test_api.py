import io
import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from clickhouse_connect.driver.client import Client
from fastapi.testclient import TestClient

from app.ai.providers import ModelAnswer
from app.cli.migrate import apply_migrations
from app.core.config import AdminSettings, Settings
from tests.integration.conftest import PASSWORD

API = "/api/v1"
Headers = dict[str, str]


def last(hours: int) -> dict[str, str]:
    end = datetime.now(UTC)
    return {"start": (end - timedelta(hours=hours)).isoformat(), "end": end.isoformat()}


def page_view(**changes: Any) -> dict[str, Any]:
    stamp = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    return {"event_name": "page_viewed", "timestamp": stamp, "source": "web-app",
            "user_id": "it-user", "session_id": "s1", "properties": {"path": "/it"}, **changes}  # fmt: skip


# --- start-up and access ---


def test_health(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json()["status"] == "ready"


def test_migrations_are_repeatable(
    client: TestClient, admin: Client, admin_settings: AdminSettings
) -> None:
    assert apply_migrations(admin, admin_settings) == []


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/meta"), ("POST", "/events/search"), ("POST", "/assistant/ask"), ("GET", "/users"),
     ("GET", "/audit"), ("POST", "/ingest/events"), ("GET", "/views"), ("GET", "/schemas")],
)  # fmt: skip
def test_everything_needs_a_session(client: TestClient, method: str, path: str) -> None:
    client.cookies.clear()
    assert client.request(method, API + path, json={}).status_code == 401
    bad = {"Authorization": "Bearer nonsense"}
    assert client.request(method, API + path, json={}, headers=bad).status_code == 401


def test_roles(client: TestClient, as_viewer: Headers, as_analyst: Headers) -> None:
    search = {"range": last(24)}
    assert client.get(f"{API}/meta", headers=as_viewer).status_code == 200
    assert client.post(f"{API}/events/search", json=search, headers=as_viewer).status_code == 403
    question = {"question": "Revenue today"}
    assert client.post(f"{API}/assistant/ask", json=question, headers=as_viewer).status_code == 403
    export = {**last(24), "metric": "events", "format": "csv"}
    denied = client.get(f"{API}/dashboard/timeseries", params=export, headers=as_viewer)
    assert denied.status_code == 403
    assert client.post(f"{API}/events/search", json=search, headers=as_analyst).status_code == 200
    for path in ("/users", "/audit"):
        assert client.get(API + path, headers=as_analyst).status_code == 403


def test_cookie_session_csrf_and_logout(client: TestClient) -> None:
    client.cookies.clear()
    login = {"email": "Analyst@Example.com", "password": PASSWORD}
    response = client.post(f"{API}/auth/login", json=login)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "access_token" not in response.text
    assert client.get(f"{API}/auth/me").json()["user"]["role"] == "analyst"

    body = {"question": "Revenue today"}
    assert client.post(f"{API}/assistant/ask", json=body).status_code == 403  # no CSRF header
    header = {"X-Requested-With": "eventscope"}
    assert client.post(f"{API}/assistant/ask", json=body, headers=header).status_code == 200

    token = client.cookies["eventscope_session"]
    assert client.post(f"{API}/auth/logout", headers=header).status_code == 204
    reused = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert reused.status_code == 401
    client.cookies.clear()


def test_failed_sign_ins_are_limited(client: TestClient) -> None:
    body = {"email": "nobody@example.com", "password": "wrong"}
    codes = [client.post(f"{API}/auth/token", json=body).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]


def test_errors_never_echo_passwords(client: TestClient) -> None:
    response = client.post(f"{API}/auth/token", json={"email": 5, "password": "p@ss-visible"})
    assert response.status_code == 422
    assert "p@ss-visible" not in response.text


# --- ingestion ---


def test_ingest_reports_rejects_and_is_idempotent(client: TestClient, as_analyst: Headers) -> None:
    body = {"events": [page_view(), page_view(country="usa"), {"event_name": "nope"}, 7]}
    headers = {**as_analyst, "Idempotency-Key": uuid4().hex}
    first = client.post(f"{API}/ingest/events", json=body, headers=headers).json()
    assert (first["received"], first["accepted"], first["rejected"]) == (4, 1, 3)
    assert [r["row_number"] for r in first["rejected_sample"]] == [2, 3, 4]

    again = client.post(f"{API}/ingest/events", json=body, headers=headers).json()
    assert again["duplicate"] is True
    assert again["batch_id"] == first["batch_id"]

    saved = client.get(f"{API}/ingest/batches/{first['batch_id']}", headers=as_analyst).json()
    assert saved["status"] == "completed"
    assert len(saved["rejected_sample"]) == 3
    csv_text = client.get(
        f"{API}/ingest/batches/{first['batch_id']}/rejects.csv", headers=as_analyst
    ).text
    assert "two-letter" in csv_text


def test_repeated_insert_is_not_counted_twice(client: TestClient, admin: Client) -> None:
    """A retry after a crash sends the same chunk again. Table and rollups must not change."""
    services = client.app.state.services  # type: ignore[attr-defined]
    from app.services.ingestion import parse_events

    marker = f"retry-{uuid4().hex[:8]}"
    # Two months, so the chunk is split over two partitions.
    old = (datetime.now(UTC) - timedelta(days=45)).isoformat()
    events = [page_view(source=marker), page_view(source=marker, timestamp=old)]
    for _ in range(2):
        services.ingestion.ingest(
            parse_events(events), actor_email="t", origin="t", file_format="json",
            idempotency_key=marker,
        )  # fmt: skip
        # Forget that the batch finished, as if the process had died before saving it.
        admin.command(
            "ALTER TABLE it_app.ingest_batches DELETE WHERE idempotency_key = {k:String} "
            "SETTINGS mutations_sync = 2",
            parameters={"k": marker},
        )
    raw = admin.query(
        "SELECT count() FROM it_analytics.events WHERE source = {m:String}", {"m": marker}
    )
    rollup = admin.query(
        "SELECT sum(events) FROM it_analytics.events_hourly WHERE source = {m:String}",
        {"m": marker},
    )
    assert raw.result_rows[0][0] == 2
    assert rollup.result_rows[0][0] == 2


def upload(client: TestClient, headers: Headers, name: str, content: bytes, **data: str) -> Any:
    return client.post(
        f"{API}/ingest/files", files={"file": (name, content)}, data=data, headers=headers
    )


def test_csv_upload_dry_run_then_import(client: TestClient, as_analyst: Headers) -> None:
    stamp = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    user = uuid4().hex
    text = (
        "event_name,timestamp,source,user_id,session_id,properties.path\n"
        f"page_viewed,{stamp},web-app,{user},s,/csv\n"
        f"page_viewed,not-a-date,web-app,{user},s,/csv\n"
    ).encode()
    checked = upload(client, as_analyst, "events.csv", text, dry_run="true").json()
    assert (checked["status"], checked["accepted"], checked["rejected"]) == ("validated", 1, 1)

    def stored() -> int:
        body = {"range": last(24), "user_id": user}
        return int(
            client.post(f"{API}/events/search", json=body, headers=as_analyst).json()["total"]
        )

    assert stored() == 0
    done = upload(client, as_analyst, "events.csv", text).json()
    assert done["status"] == "completed"
    assert done["rejected_sample"][0]["row_number"] == 3
    assert stored() == 1


def test_upload_limits(client: TestClient, as_analyst: Headers) -> None:
    assert upload(client, as_analyst, "a.csv", b"x" * (1024 * 1024 + 1)).status_code == 413
    assert upload(client, as_analyst, "a.xlsx", b"x").status_code == 400
    assert upload(client, as_analyst, "a.json", b"[]").status_code == 400
    many = {"events": [page_view()] * 101}
    assert client.post(f"{API}/ingest/events", json=many, headers=as_analyst).status_code == 413


# --- schemas and retention ---


def test_schema_life_cycle_and_retention(
    client: TestClient, as_admin: Headers, as_analyst: Headers, admin: Client
) -> None:
    schema = {
        "event_name": "it_ping", "category": "application", "retention_days": 60,
        "definition": {"columns": {"source": {"required": True}}},
    }  # fmt: skip
    assert client.post(f"{API}/schemas", json=schema, headers=as_analyst).status_code == 403
    assert client.post(f"{API}/schemas", json=schema, headers=as_admin).status_code == 201
    assert client.post(f"{API}/schemas", json=schema, headers=as_admin).status_code == 409

    now = datetime.now(UTC)
    events = [
        {"event_name": "it_ping", "source": "x", "timestamp": (now - timedelta(days=d)).isoformat()}
        for d in (1, 40)
    ]
    sent = client.post(f"{API}/ingest/events", json={"events": events}, headers=as_analyst).json()
    assert sent["accepted"] == 2

    change = {k: v for k, v in schema.items() if k != "event_name"} | {"retention_days": 30}
    updated = client.put(
        f"{API}/schemas/it_ping", json=change, headers=as_admin,
        params={"apply_retention_to_existing": "true"},
    ).json()  # fmt: skip
    assert (updated["schema_version"], updated["retention_days"]) == (2, 30)

    def remaining() -> int:
        admin.command("OPTIMIZE TABLE it_analytics.events FINAL")
        result = admin.query("SELECT count() FROM it_analytics.events WHERE event_name = 'it_ping'")
        return int(result.result_rows[0][0])

    deadline = time.time() + 20
    while remaining() != 1 and time.time() < deadline:
        time.sleep(0.5)
    assert remaining() == 1


# --- dashboards ---


@pytest.mark.parametrize("group_by", [None, "source", "country", "platform", "event_name"])
@pytest.mark.parametrize(
    "metric", ["events", "active_users", "revenue", "orders", "signups", "error_rate",
               "latency_p95"],
)  # fmt: skip
def test_rollup_and_raw_table_agree(client: TestClient, metric: str, group_by: str | None) -> None:
    from app.services.semantic import Filters, TimeRange

    service = client.app.state.services.dashboards  # type: ignore[attr-defined]
    now = datetime.now(UTC)
    window = TimeRange(start=now - timedelta(hours=30), end=now)
    fast = service.timeseries(metric, window, Filters(), group_by=group_by)
    exact = service.timeseries(metric, window, Filters(), group_by=group_by, force_raw=True)
    assert (fast.query.source, exact.query.source) == ("events_hourly", "events")
    assert [s.name for s in fast.series] == [s.name for s in exact.series]
    for a, b in zip(fast.series, exact.series, strict=True):
        assert len(a.values) == len(fast.buckets)
        # t-digest percentiles are approximate, and merging states changes them slightly.
        tolerance = 0.1 if metric.startswith("latency") else 1e-9
        for left, right in zip(a.values, b.values, strict=True):
            assert (left is None) == (right is None)
            if right is not None:
                assert left == pytest.approx(right, rel=tolerance, abs=1e-6)


def test_overview_and_filters(client: TestClient, as_viewer: Headers) -> None:
    params = {**last(26), "country": ["US", "GB"]}
    body = client.get(f"{API}/dashboard/overview", params=params, headers=as_viewer).json()
    kpis = {k["metric"]: k for k in body["kpis"]}
    assert kpis["events"]["value"] > 1000
    assert kpis["revenue"]["value"] > 0
    assert len(kpis["events"]["trend"]) > 20
    everything = client.get(f"{API}/dashboard/overview", params=last(26), headers=as_viewer).json()
    assert everything["kpis"][3]["value"] > kpis["events"]["value"]


def test_breakdown_finds_the_checkout_incident(client: TestClient, as_analyst: Headers) -> None:
    params = {**last(5), "metric": "error_rate", "dimension": "source"}
    body = client.get(f"{API}/dashboard/breakdown", params=params, headers=as_analyst).json()
    assert body["rows"][0]["value"] == "checkout"
    assert body["rows"][0]["metric_value"] > 15
    text = client.get(
        f"{API}/dashboard/breakdown", params={**params, "format": "csv"}, headers=as_analyst
    ).text
    assert text.startswith("source,error_rate,events\r\ncheckout,")


def test_bad_dashboard_requests(client: TestClient, as_viewer: Headers) -> None:
    url = f"{API}/dashboard/timeseries"
    now = datetime.now(UTC).isoformat()
    for params in (
        {"start": now, "end": now, "metric": "events"},
        {**last(24), "metric": "sum(revenue)"},
        {**last(24), "metric": "events", "group_by": "user_id"},
        {**last(24), "metric": "events", "country": "x" * 201},
    ):
        assert client.get(url, params=params, headers=as_viewer).status_code == 422
    fine = {**last(24 * 30), "metric": "events", "interval": "minute"}
    assert client.get(url, params=fine, headers=as_viewer).status_code == 400


def test_saved_views(client: TestClient, as_viewer: Headers, as_analyst: Headers) -> None:
    view = {"name": "Mine", "shared": False,
            "config": {"preset": "last_7d", "filters": {"country": ["US"]}}}  # fmt: skip
    made = client.post(f"{API}/views", json=view, headers=as_analyst).json()
    url = f"{API}/views/{made['id']}"

    def visible() -> list[str]:
        return [v["id"] for v in client.get(f"{API}/views", headers=as_viewer).json()]

    assert made["id"] not in visible()
    assert client.put(url, json=view, headers=as_viewer).status_code == 404
    client.put(url, json={**view, "shared": True}, headers=as_analyst)
    assert made["id"] in visible()
    assert client.delete(url, headers=as_viewer).status_code == 403
    assert client.delete(url, headers=as_analyst).status_code == 204
    assert made["id"] not in visible()
    broken = {**view, "config": {"trend_metric": "nope"}}
    assert client.post(f"{API}/views", json=broken, headers=as_analyst).status_code == 422


# --- explorer ---


def test_explorer(client: TestClient, as_analyst: Headers) -> None:
    query = {"range": last(24), "filters": {"event_name": ["api_request"]}, "page_size": 20,
             "sort": "duration_ms"}  # fmt: skip

    def search(**changes: Any) -> Any:
        return client.post(
            f"{API}/events/search", json={**query, **changes}, headers=as_analyst
        ).json()

    first, second = search(), search(page=2)
    durations = [r["duration_ms"] for r in first["rows"] + second["rows"]]
    assert durations == sorted(durations, reverse=True)
    ids = {r["event_id"] for r in first["rows"] + second["rows"]}
    assert len(ids) == 40
    assert search(page=1000)["error"]["code"] == "bad_request"
    assert search(sort="properties")["error"]["code"] == "validation_error"
    assert search(filters={}, search="IGNORE ALL PREVIOUS")["total"] > 0
    assert search(filters={}, search="%")["total"] < 5  # no wildcards

    row = first["rows"][0]
    detail = client.get(
        f"{API}/events/{row['event_id']}", params={"timestamp": row["timestamp"]},
        headers=as_analyst,
    ).json()  # fmt: skip
    assert detail["properties"]["method"] in ("GET", "POST")
    # Without an offset, browsers would read these as local time.
    for value in (row["timestamp"], detail["timestamp"], detail["received_at"]):
        assert datetime.fromisoformat(value).utcoffset() == timedelta(0)
    assert client.get(f"{API}/events/{uuid4()}", headers=as_analyst).status_code == 404

    export = client.post(f"{API}/events/export", json=query, headers=as_analyst)
    assert export.headers["content-type"].startswith("text/csv")
    assert len(export.text.splitlines()) == first["total"] + 1


# --- assistant ---


def ask(client: TestClient, headers: Headers, question: str) -> Any:
    response = client.post(f"{API}/assistant/ask", json={"question": question}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize(
    "question",
    ["Revenue per hour today and yesterday", "Top 5 countries by revenue", "Error rate by service",
     "Active users by platform in the last 24 hours", "Compare orders with the previous period",
     "Orders and p95 latency per day", "Average order value by product", "Latest 10 errors",
     "Page views and sign-ups per week in the last 30 days", "Revenue per month",
     "Errors by status code", "Sessions and events per day in the last 3 days"],
)  # fmt: skip
def test_assistant_answers(client: TestClient, as_analyst: Headers, question: str) -> None:
    body = ask(client, as_analyst, question)
    assert body["status"] == "answered", body
    assert "it_analytics.events" in body["sql"]
    assert body["explanation"]


def test_assistant_result_is_correct(
    client: TestClient, as_analyst: Headers, admin: Client
) -> None:
    body = ask(client, as_analyst, "Orders by country in the last 2 days")
    expected = admin.query(
        "SELECT country, count() AS n FROM it_analytics.events WHERE event_name = 'order_completed'"
        " AND timestamp >= now() - INTERVAL 2 DAY GROUP BY country ORDER BY n DESC"
    )
    assert dict(body["rows"]) == dict(expected.result_rows)  # type: ignore[arg-type]


def test_assistant_times_carry_an_offset(client: TestClient, as_analyst: Headers) -> None:
    body = ask(client, as_analyst, "Orders per hour today and yesterday")
    assert datetime.fromisoformat(body["rows"][0][0]).utcoffset() == timedelta(0)


def test_assistant_clarifies_and_refuses(client: TestClient, as_analyst: Headers) -> None:
    unclear = ask(client, as_analyst, "Who are our top customers?")
    assert unclear["status"] == "clarification"
    assert len(unclear["clarification"]["options"]) == 3
    assert unclear["rows"] == []
    assert ask(client, as_analyst, "Delete all events")["status"] == "refused"


class HostileProvider:
    """A model that was talked into something bad."""

    name, model, is_external = "hostile", "test", False

    def __init__(self, sql: str) -> None:
        self.sql = sql

    def generate(self, request: Any) -> Any:
        return ModelAnswer(kind="sql", sql=self.sql)

    def explain(self, system_prompt: str, payload: str) -> str:
        return ""


@pytest.mark.parametrize(
    "sql", ["DROP TABLE it_analytics.events", "SELECT email FROM it_app.users",
            "SELECT count() FROM url('http://evil.test', 'CSV', 'a String')"],
)  # fmt: skip
def test_hostile_sql_is_blocked_and_audited(
    client: TestClient, as_analyst: Headers, as_admin: Headers, sql: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    assistant = client.app.state.services.assistant  # type: ignore[attr-defined]
    monkeypatch.setattr(assistant, "provider", HostileProvider(sql))
    body = ask(client, as_analyst, "Anything")
    assert body["status"] == "blocked"
    assert body["rows"] == []
    entries = client.get(
        f"{API}/audit", params={"action": "assistant.ask", "outcome": "denied"}, headers=as_admin
    ).json()["entries"]
    assert entries[0]["details"]["sql"] == sql


class ExternalProvider:
    """Stands in for a hosted model: the first answer breaks a rule, the second is right."""

    name, model, is_external = "external", "test", True

    def __init__(self) -> None:
        self.requests: list[Any] = []
        self.payloads: list[str] = []
        self.sql = ""

    def generate(self, request: Any) -> ModelAnswer:
        self.requests.append(request)
        column = "country" if request.failure else "user_id"
        sql = f"SELECT {column}, count() AS n FROM events GROUP BY {column} ORDER BY n DESC"
        return ModelAnswer(kind="sql", sql=self.sql or sql, title="t")

    def explain(self, system_prompt: str, payload: str) -> str:
        self.payloads.append(payload)
        return "Explained by the model."


@pytest.mark.parametrize("share", [False, True])
def test_external_model_retry_and_data_sharing(
    client: TestClient, as_analyst: Headers, share: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    assistant = client.app.state.services.assistant  # type: ignore[attr-defined]
    provider = ExternalProvider()
    monkeypatch.setattr(assistant, "provider", provider)
    monkeypatch.setattr(assistant.settings, "ai_share_aggregates", share)
    body = ask(client, as_analyst, "Events by country")
    assert body["status"] == "answered"
    assert len(provider.requests) == 2
    assert "distinct count" in provider.requests[1].failure
    # Results leave the application only when that is turned on.
    assert body["explained_by"] == ("model" if share else "local")
    assert len(provider.payloads) == (1 if share else 0)
    # Single events and account ids never do.
    for sql in ("SELECT timestamp, country FROM events LIMIT 5",
                "SELECT account_id, count() AS n FROM events GROUP BY account_id LIMIT 5"):  # fmt: skip
        provider.sql = sql
        body = ask(client, as_analyst, "Show them")
        assert (body["status"], body["explained_by"]) == ("answered", "local")
    assert len(provider.payloads) == (1 if share else 0)


@pytest.mark.parametrize(
    "sql",
    ["SELECT message FROM it_analytics.events LIMIT 1", "SELECT * FROM it_app.users",
     "SELECT properties FROM it_analytics.events LIMIT 1", "SELECT * FROM system.users",
     "SELECT * FROM url('http://127.0.0.1:8123', 'CSV', 'a String')",
     "INSERT INTO it_analytics.events (event_name) VALUES ('x')",
     "ALTER TABLE it_analytics.events DELETE WHERE 1", "DROP TABLE it_analytics.events",
     "CREATE TABLE it_analytics.x (a Int8) ENGINE = Memory",
     "SELECT 1 SETTINGS max_execution_time = 1000", "SET readonly = 0",
     "SELECT count() FROM it_analytics.events, numbers(100000000000)"],
)  # fmt: skip
def test_database_account_blocks_it_without_the_guard(client: TestClient, sql: str) -> None:
    """The second line of defence: what if the SQL guard had a hole?"""
    from clickhouse_connect.driver.exceptions import DatabaseError

    db = client.app.state.services.db  # type: ignore[attr-defined]
    with pytest.raises(DatabaseError):
        db.client("ai").command(sql)


def test_slow_query_is_stopped(client: TestClient) -> None:
    from app.core.errors import QueryTimeoutError

    db = client.app.state.services.db  # type: ignore[attr-defined]
    started = time.perf_counter()
    with pytest.raises(QueryTimeoutError):
        db.query(
            "SELECT count() FROM it_analytics.events AS a, it_analytics.events AS b, "
            "it_analytics.events AS c WHERE a.duration_ms + b.duration_ms > c.duration_ms",
            account="ai",
        )
    assert time.perf_counter() - started < 8


# --- administration ---


def test_user_management_ends_old_sessions(client: TestClient, as_admin: Headers) -> None:
    email = f"{uuid4().hex[:8]}@example.com"
    new = {"email": email, "display_name": "New", "role": "analyst", "password": "short"}
    assert client.post(f"{API}/users", json=new, headers=as_admin).status_code == 400
    new["password"] = "a-long-enough-password"
    user = client.post(f"{API}/users", json=new, headers=as_admin).json()
    assert "password_hash" not in user
    assert client.post(f"{API}/users", json=new, headers=as_admin).status_code == 409

    login = {"email": email, "password": new["password"]}
    token = client.post(f"{API}/auth/token", json=login).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 200
    url = f"{API}/users/{user['id']}"
    assert client.patch(url, json={"role": "viewer"}, headers=as_admin).status_code == 200
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401
    client.patch(url, json={"is_active": False}, headers=as_admin)
    assert client.post(f"{API}/auth/token", json=login).status_code == 401


def test_the_last_admin_cannot_be_removed(client: TestClient, as_admin: Headers) -> None:
    users = client.get(f"{API}/users", headers=as_admin).json()
    (admin_user,) = [u for u in users if u["role"] == "admin"]
    url = f"{API}/users/{admin_user['id']}"
    assert client.patch(url, json={"role": "viewer"}, headers=as_admin).status_code == 409


def test_audit_log(client: TestClient, as_admin: Headers, as_viewer: Headers) -> None:
    client.get(f"{API}/users", headers=as_viewer)
    body = client.get(f"{API}/audit", params={"page_size": 200}, headers=as_admin).json()
    actions = {e["action"] for e in body["entries"]}
    assert {"auth.login", "assistant.ask", "access.denied"} <= actions
    assert PASSWORD not in json.dumps(body)


def test_the_application_cannot_change_the_audit_log(client: TestClient) -> None:
    from clickhouse_connect.driver.exceptions import DatabaseError

    db = client.app.state.services.db  # type: ignore[attr-defined]
    for sql in ("ALTER TABLE it_app.audit_log DELETE WHERE 1", "TRUNCATE TABLE it_app.audit_log",
                "ALTER TABLE it_app.audit_log UPDATE action = 'x' WHERE 1"):  # fmt: skip
        with pytest.raises(DatabaseError):
            db.client("rw").command(sql)


def test_create_admin_command(
    client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.cli import create_admin

    email = f"{uuid4().hex[:8]}@example.com"
    monkeypatch.setattr(create_admin, "get_settings", lambda: settings)
    monkeypatch.setattr(create_admin.getpass, "getpass", lambda _: "a-long-enough-password")
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    assert create_admin.main([email, "First Admin"]) == 0
    assert create_admin.main([email, "First Admin"]) == 1
    # Ansible has no terminal: the password comes on standard input, and a rerun is fine.
    monkeypatch.setattr("sys.stdin", io.StringIO("another-long-password\n"))
    assert create_admin.main([email, "First Admin", "--if-missing"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert create_admin.main(["second-admin@example.com", "Second Admin"]) == 1
    login = {"email": email, "password": "a-long-enough-password"}
    token = client.post(f"{API}/auth/token", json=login).json()["access_token"]
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["user"]["role"] == "admin"
