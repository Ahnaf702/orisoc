"""One tenant must never see, change or influence another, whatever path a request takes."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from clickhouse_connect.driver.client import Client
from fastapi.testclient import TestClient

from app.api.deps import Services
from app.cli.migrate import provision
from app.core.clickhouse import Database
from app.core.config import AdminSettings, Settings
from app.core.errors import QueryFailedError
from app.core.tenants import RateLimit, scoped

PASSWORD = "tenant-password-1"
SECRET = "only-for-acme-7361"
NOW = datetime.now(UTC)
DAY = {
    "start": (NOW - timedelta(hours=23)).isoformat(),
    "end": (NOW + timedelta(hours=1)).isoformat(),
}


@pytest.fixture(scope="module")
def tenants(
    client: TestClient, admin: Client, admin_settings: AdminSettings, as_admin: dict[str, str]
) -> Iterator[dict[str, dict[str, str]]]:
    """Two tenants, each with an administrator. acme has a log source, an event and an alert."""
    services: Services = client.app.state.services  # type: ignore[attr-defined]
    headers = {}
    for slug in ("acme", "globex"):
        body = {"slug": slug, "name": f"{slug.title()} Ltd", "eps_limit": 0}
        reply = client.post("/api/v1/tenants", json=body, headers=as_admin)
        assert reply.status_code == 201
        assert reply.json()["status"] == "pending"
        # A tenant without databases cannot be opened.
        denied = client.get("/api/v1/sources", headers={**as_admin, "X-OriSOC-Tenant": slug})
        assert denied.status_code == 403
        provision(admin, admin_settings, slug)
        services.platform.tenants.activate(slug)
        inside = {**as_admin, "X-OriSOC-Tenant": slug}
        user = {"email": f"boss@{slug}.example", "display_name": "Boss", "role": "admin",
                "password": PASSWORD}  # fmt: skip
        assert client.post("/api/v1/users", json=user, headers=inside).status_code == 201
        token = client.post(
            "/api/v1/auth/token", json={"email": user["email"], "password": PASSWORD}
        )
        headers[slug] = {"Authorization": f"Bearer {token.json()['access_token']}"}
    yield headers
    for slug in ("acme", "globex"):
        own = scoped(admin_settings, slug)
        for database in (own.analytics_db, own.app_db):
            admin.command(f"DROP DATABASE IF EXISTS {database} SYNC")
        for account in (own.clickhouse_rw_user, own.clickhouse_ro_user, own.clickhouse_ai_user,
                        own.clickhouse_ingest_user):  # fmt: skip
            admin.command(f"DROP USER IF EXISTS {account}")


@pytest.fixture(scope="module")
def acme_event(client: TestClient, tenants: dict[str, dict[str, str]]) -> dict[str, Any]:
    source = {"name": "Acme web", "transport": "http", "parser": "auto"}
    created = client.post("/api/v1/sources", json=source, headers=tenants["acme"]).json()
    key = created["key"]
    assert key.startswith("ori_acme.")
    line = f"<38>1 - web1 sshd 1 - - Failed password for {SECRET} from 203.0.113.9 port 22 ssh2"
    sent = client.post("/api/v1/logs", content=line, headers={"Authorization": f"Bearer {key}"})
    assert sent.status_code == 200, sent.text
    found = client.post("/api/v1/logs/search", headers=tenants["acme"], json={
        "range": DAY, "query": f"user:{SECRET}"}).json()  # fmt: skip
    assert found["total"] == 1
    return {"key": key, "event": found["rows"][0], "source": created["source"]}


def test_events_stay_in_their_tenant(
    client: TestClient, tenants: dict[str, dict[str, str]], acme_event: dict[str, Any],
    as_analyst: dict[str, str],
) -> None:  # fmt: skip
    query = {"range": DAY, "query": SECRET}
    for headers in (tenants["globex"], as_analyst):
        assert client.post("/api/v1/logs/search", json=query, headers=headers).json()["total"] == 0
        # A leaked id does not help either.
        reply = client.get(f"/api/v1/logs/{acme_event['event']['event_id']}", headers=headers)
        assert reply.status_code == 404
        exported = client.post("/api/v1/logs/export", json=query, headers=headers)
        assert SECRET not in exported.text


def test_configuration_users_and_audit_stay_in_their_tenant(
    client: TestClient, tenants: dict[str, dict[str, str]], acme_event: dict[str, Any]
) -> None:
    globex, source = tenants["globex"], acme_event["source"]
    assert client.get("/api/v1/sources", headers=globex).json() == []
    change = {"name": "Taken", "transport": "http"}
    assert (
        client.put(f"/api/v1/sources/{source['id']}", json=change, headers=globex).status_code
        == 404
    )
    users = client.get("/api/v1/users", headers=globex).json()
    assert [u["email"] for u in users] == ["boss@globex.example"]
    acme_boss = client.get("/api/v1/users", headers=tenants["acme"]).json()[0]
    for change in ({"is_active": False}, {"password": "taken-over-123456"}):
        reply = client.patch(f"/api/v1/users/{acme_boss['id']}", json=change, headers=globex)
        assert reply.status_code == 404
    audit = client.get("/api/v1/audit?page_size=200", headers=globex).json()["entries"]
    others = [e for e in audit if e["actor_email"] != "boss@globex.example"]
    assert [e for e in others if "acme" in str(e).lower()] == []


@pytest.mark.parametrize("path", ["/api/v1/sources", "/api/v1/tenants"])
def test_a_tenant_administrator_cannot_open_another_tenant(
    client: TestClient, tenants: dict[str, dict[str, str]], path: str
) -> None:
    for slug in ("acme", "default", "nobody"):
        reply = client.get(path, headers={**tenants["globex"], "X-OriSOC-Tenant": slug})
        assert reply.status_code == 403
    assert client.get("/api/v1/tenants", headers=tenants["globex"]).status_code == 403


def test_the_database_refuses_what_the_application_might_forget(
    client: TestClient, tenants: dict[str, dict[str, str]], settings: Settings
) -> None:
    globex = Database(scoped(settings, "globex"))
    for account in ("rw", "ro", "ai", "ingest"):
        with pytest.raises(QueryFailedError):
            globex.query("SELECT count() FROM it_analytics_acme.security_events", account=account)  # type: ignore[arg-type]
        with pytest.raises(QueryFailedError):
            globex.query("SELECT count() FROM it_app_acme.users", account=account)  # type: ignore[arg-type]
    services: Services = client.app.state.services  # type: ignore[attr-defined]
    acme, other = (services.platform.services(s) for s in ("acme", "globex"))
    acme.pg.run(
        "INSERT INTO cases (number, title, severity, created_by) VALUES (1, 'x', 'low', 'a')"
    )
    assert acme.pg.one("SELECT count(*) AS n FROM cases") == {"n": 1}
    assert other.pg.one("SELECT count(*) AS n FROM cases") == {"n": 0}
    assert other.pg.run("UPDATE cases SET title = 'changed'") == 0
    with pytest.raises(QueryFailedError):  # nobody can write rows for somebody else
        other.pg.run("INSERT INTO cases (tenant, number, title, severity, created_by) "
                     "VALUES ('acme', 2, 'x', 'low', 'a')")  # fmt: skip
    acme.pg.run("DELETE FROM cases")


def test_the_assistant_only_reads_its_tenant(
    client: TestClient, tenants: dict[str, dict[str, str]], acme_event: dict[str, Any]
) -> None:
    question = {"question": "Failed logons by source IP in the last 24 hours"}
    own = client.post("/api/v1/assistant/ask", json=question, headers=tenants["acme"]).json()
    other = client.post("/api/v1/assistant/ask", json=question, headers=tenants["globex"]).json()
    assert "203.0.113.9" in str(own["rows"])
    assert "it_analytics_globex" in other["sql"] or "it_analytics_acme" not in other["sql"]
    assert "203.0.113.9" not in str(other["rows"])


def test_platform_administrators_leave_a_trace(
    client: TestClient, tenants: dict[str, dict[str, str]], as_admin: dict[str, str]
) -> None:
    inside = {**as_admin, "X-OriSOC-Tenant": "acme"}
    source = {"name": "Added by the platform", "transport": "http"}
    assert client.post("/api/v1/sources", json=source, headers=inside).status_code == 201
    entries = client.get("/api/v1/audit", headers=tenants["acme"]).json()["entries"]
    entry = next(e for e in entries if e["resource"] == "Added by the platform")
    assert entry["actor_email"] == "admin@example.com"
    assert entry["details"]["from_tenant"] == "default"


def test_limits_and_suspension(
    client: TestClient, tenants: dict[str, dict[str, str]], as_admin: dict[str, str],
    acme_event: dict[str, Any],
) -> None:  # fmt: skip
    key = {"Authorization": f"Bearer {acme_event['key']}"}

    def configure(**values: Any) -> None:
        body = {"name": "Acme Ltd", "status": "active", "eps_limit": 0, **values}
        assert client.put("/api/v1/tenants/acme", json=body, headers=as_admin).status_code == 200

    configure(eps_limit=2)  # a burst of 20 passes
    codes = [
        client.post("/api/v1/logs", content="a\nb\nc\nd\ne", headers=key).status_code
        for _ in range(8)
    ]
    assert codes[:4] == [200] * 4
    assert 429 in codes[4:]
    configure(status="suspended")
    assert client.post("/api/v1/logs", content="x", headers=key).status_code == 401
    assert client.get("/api/v1/sources", headers=tenants["acme"]).status_code == 403
    assert client.get("/api/v1/sources", headers=tenants["globex"]).status_code == 200
    configure()
    assert client.get("/api/v1/sources", headers=tenants["acme"]).status_code == 200
    first = {"name": "Default", "status": "suspended", "eps_limit": 0}
    assert client.put("/api/v1/tenants/default", json=first, headers=as_admin).status_code == 409


def test_custom_roles(client: TestClient, tenants: dict[str, dict[str, str]]) -> None:
    acme = tenants["acme"]
    role = {"description": "Reads logs", "permissions": ["logs:read"]}
    assert client.put("/api/v1/roles/log-reader", json=role, headers=acme).status_code == 200
    user = {"email": "reader@acme.example", "display_name": "Reader", "role": "log-reader",
            "password": PASSWORD}  # fmt: skip
    assert client.post("/api/v1/users", json=user, headers=acme).status_code == 201
    # The role exists in its own tenant only.
    other = {**user, "email": "reader@globex.example"}
    assert client.post("/api/v1/users", json=other, headers=tenants["globex"]).status_code == 400
    token = client.post(
        "/api/v1/auth/token", json={"email": user["email"], "password": PASSWORD}
    ).json()
    reader = {"Authorization": f"Bearer {token['access_token']}"}
    query = {"range": DAY}
    assert client.post("/api/v1/logs/search", json=query, headers=reader).status_code == 200
    assert client.get("/api/v1/alerts", headers=reader).status_code == 403
    # Rights follow the role at once.
    role["permissions"] = ["alerts:read"]
    client.put("/api/v1/roles/log-reader", json=role, headers=acme)
    assert client.get("/api/v1/alerts", headers=reader).status_code == 200
    assert client.post("/api/v1/logs/search", json=query, headers=reader).status_code == 403
    assert client.delete("/api/v1/roles/log-reader", headers=acme).status_code == 409
    for name, permissions in (("admin", ["logs:read"]), ("root", ["tenants:manage"])):
        bad = client.put(f"/api/v1/roles/{name}", json={"permissions": permissions}, headers=acme)
        assert bad.status_code in (400, 409)


def test_nobody_can_give_more_rights_than_they_have(
    client: TestClient, tenants: dict[str, dict[str, str]]
) -> None:
    globex = tenants["globex"]
    role = {"permissions": ["users:manage", "logs:read"]}
    assert client.put("/api/v1/roles/helpdesk", json=role, headers=globex).status_code == 200
    user = {"email": "help@globex.example", "display_name": "Help", "role": "helpdesk",
            "password": PASSWORD}  # fmt: skip
    client.post("/api/v1/users", json=user, headers=globex)
    token = client.post(
        "/api/v1/auth/token", json={"email": user["email"], "password": PASSWORD}
    ).json()
    helpdesk = {"Authorization": f"Bearer {token['access_token']}"}
    friend = {**user, "email": "friend@globex.example", "role": "admin"}
    assert client.post("/api/v1/users", json=friend, headers=helpdesk).status_code == 403
    wide = {"permissions": ["response:approve"]}
    assert client.put("/api/v1/roles/helpdesk", json=wide, headers=helpdesk).status_code == 403
    boss = next(
        u for u in client.get("/api/v1/users", headers=globex).json() if u["role"] == "admin"
    )
    takeover = client.patch(f"/api/v1/users/{boss['id']}", json={"password": "new-password-123"},
                            headers=helpdesk)  # fmt: skip
    assert takeover.status_code == 403


def test_rate_limit() -> None:
    limit = RateLimit(10)
    assert limit.allow(100)
    assert not limit.allow(50)
    limit.set(0)
    assert limit.allow(10**9)
    with pytest.raises(ValueError, match="not a tenant name"):
        scoped(AdminSettings(), "a; DROP DATABASE app")


def test_credentials_and_integrations_stay_in_their_tenant(
    client: TestClient, tenants: dict[str, dict[str, str]], services: Services
) -> None:
    from pydantic import SecretStr

    from app.services.credentials import CredentialService

    acme, globex = tenants["acme"], tenants["globex"]
    own = services.platform.services("acme").credentials
    own._key = "a-key-for-this-test-with-32-characters"
    url = "/api/v1/credentials"
    assert client.put(f"{url}/portal", json={"value": SECRET}, headers=acme).status_code == 200
    assert client.get(url, headers=globex).json() == []
    assert client.delete(f"{url}/portal", headers=globex).status_code == 404
    # The same encrypted value in another tenant cannot be opened, even with the same key.
    row = own.pg.one("SELECT sealed FROM credentials WHERE name = 'portal'")
    assert row
    other = CredentialService(services.platform.services("globex").pg, SecretStr(own._key))
    with pytest.raises(Exception, match="another CREDENTIALS_KEY"):
        other.unseal("portal", bytes(row["sealed"]))
    assert client.get("/api/v1/integrations", headers=globex).json() == []
    assert [i["name"] for i in client.get("/api/v1/integrations", headers=acme).json()]
    # An input makes the server connect elsewhere, so it belongs to the platform.
    body = {"kind": "http", "settings": {"url": "http://10.0.0.1/"}}
    assert client.post("/api/v1/inputs/test", json=body, headers=acme).status_code == 403


def test_new_records_stay_in_their_tenant(
    client: TestClient, as_admin: dict[str, str], tenants: dict[str, dict[str, str]]
) -> None:
    """Version 0.6: lists, holds, playbooks, scopes, notebooks, keys and the rest."""
    acme, globex = tenants["acme"], tenants["globex"]
    now = datetime.now(UTC)
    period = {"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat()}
    made = {
        "lists": {"name": "secret_list"},
        "evidence/holds": {"name": "Secret hold", "reason": "A letter of the court", "reference": "1", **period},
        "playbooks": {"name": "Secret playbook", "playbook": {"start": "a", "steps": {
            "a": {"type": "note", "title": "x", "text": "x"}}}},
        "access/scopes": {"name": "Secret scope", "users": ["x@example.com"], "sources": ["x"]},
        "notebooks": {"name": "Secret notebook", "question": "Who?", **period},
        "boards": {"name": "Secret board", "panels": [{"title": "x"}]},
        "third-parties": {"name": "Secret company", "service": "Hosting"},
    }  # fmt: skip
    for path, body in made.items():
        answer = client.post(f"/api/v1/{path}", headers=acme, json=body)
        assert answer.status_code == 201, (path, answer.text)
        assert "ecret" in client.get(f"/api/v1/{path}", headers=acme).text, path
        assert "ecret" not in client.get(f"/api/v1/{path}", headers=globex).text, path
        assert "ecret" not in client.get(f"/api/v1/{path}", headers=as_admin).text, path
    hold = client.get("/api/v1/evidence/holds", headers=acme).json()[0]["id"]
    assert client.get(f"/api/v1/evidence/holds/{hold}/events", headers=globex).status_code == 404
    custody = client.get("/api/v1/evidence/custody", headers=globex).json()
    assert custody["log"] == []


def test_the_provider_asks_before_a_visit(
    client: TestClient, as_admin: dict[str, str], tenants: dict[str, dict[str, str]]
) -> None:
    acme = tenants["acme"]
    visit = {**as_admin, "X-OriSOC-Tenant": "acme"}
    assert client.get("/api/v1/sources", headers=visit).status_code == 200
    policy = {"needs_grant": True}
    assert (
        client.put(
            "/api/v1/oversight/policy", headers=visit, json={"needs_grant": False}
        ).status_code
        == 403
    )
    assert client.put("/api/v1/oversight/policy", headers=acme, json=policy).status_code == 204
    assert client.get("/api/v1/sources", headers=visit).status_code == 403
    grant = {"supervisor": "admin@example.com", "reason": "Help with a source", "hours": 1}
    made = client.post("/api/v1/oversight/grants", headers=acme, json=grant)
    assert made.status_code == 201, made.text
    assert client.get("/api/v1/sources", headers=visit).status_code == 200
    assert client.post("/api/v1/oversight/grants", headers=visit, json=grant).status_code == 403
    client.post(f"/api/v1/oversight/grants/{made.json()['id']}/end", headers=acme)
    assert client.get("/api/v1/sources", headers=visit).status_code == 403
    client.put("/api/v1/oversight/policy", headers=acme, json={"needs_grant": False})
