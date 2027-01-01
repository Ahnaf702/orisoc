"""Integration tests use their own databases and accounts, new for every file of tests."""

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from clickhouse_connect.driver.client import Client
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.api.deps import Services
from app.cli.migrate import (
    apply_accounts,
    apply_migrations,
    connect,
    connect_postgres,
    migrate_postgres,
)
from app.core.config import AdminSettings, Settings
from app.main import create_app
from app.services.ingestion import parse_events
from app.services.sample_data import DATASETS, Generator
from app.siem.inputs import InputData, InputService, Setup
from app.siem.inputs.runner import Runner

PASSWORD = "integration-password"
ACCOUNTS: dict[str, Any] = {
    "analytics_db": "it_analytics", "app_db": "it_app",
    "clickhouse_rw_user": "it_rw", "clickhouse_ro_user": "it_ro", "clickhouse_ai_user": "it_ai",
    "clickhouse_ingest_user": "it_ingest", "clickhouse_ingest_password": SecretStr("it-ingest"),
    "clickhouse_rw_password": SecretStr("it-rw"), "clickhouse_ro_password": SecretStr("it-ro"),
    "clickhouse_ai_password": SecretStr("it-ai"), "ai_max_execution_seconds": 2,
    "postgres_db": "it_orisoc", "postgres_app_user": "it_app", "postgres_app_password": SecretStr("it-app"),
}  # fmt: skip


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if "integration" in str(item.path):
            item.add_marker(pytest.mark.integration)


@pytest.fixture(scope="module")
def admin_settings() -> AdminSettings:
    if not os.environ.get("CLICKHOUSE_ADMIN_PASSWORD"):
        pytest.skip("CLICKHOUSE_ADMIN_PASSWORD is not set, so there is no database to test with")
    return AdminSettings(**ACCOUNTS)


def _drop(client: Client) -> None:
    for database in ("it_analytics", "it_app"):
        client.command(f"DROP DATABASE IF EXISTS {database} SYNC")
    client.command("DROP USER IF EXISTS it_rw, it_ro, it_ai, it_ingest")
    client.command("DROP SETTINGS PROFILE IF EXISTS it_ro_profile, it_ai_profile")
    client.command("DROP QUOTA IF EXISTS it_ai_quota")


@pytest.fixture(scope="module")
def admin(admin_settings: AdminSettings) -> Iterator[Client]:
    client = connect(admin_settings, attempts=3)
    _drop(client)
    assert len(apply_migrations(client, admin_settings)) >= 7
    apply_accounts(client, admin_settings)
    maintenance = admin_settings.model_copy(update={"postgres_db": "orisoc"})
    with connect_postgres(maintenance, attempts=3) as connection:
        connection.autocommit = True
        connection.execute("DROP DATABASE IF EXISTS it_orisoc WITH (FORCE)")
        connection.execute("CREATE DATABASE it_orisoc")
    with connect_postgres(admin_settings, attempts=3) as connection:
        assert migrate_postgres(connection, admin_settings)
    yield client
    _drop(client)


@pytest.fixture(scope="module")
def settings(admin: Client) -> Settings:
    return Settings(
        app_env="test", jwt_secret="integration-test-secret-integration", seed_demo_users=True,
        demo_password=PASSWORD, login_max_failures=3, ai_requests_per_minute=1000, max_json_events=100,
        credentials_key="integration-key-integration-key-1234",
        data_token_key="integration-token-key-integration-1234",
        max_upload_bytes=1024 * 1024, ingest_chunk_rows=1000, log_level="WARNING",
        max_log_body_bytes=200_000, intel_internal_domains="corp.example", **ACCOUNTS,
    )  # fmt: skip


@pytest.fixture(scope="module")
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        services = test_client.app.state.services  # type: ignore[attr-defined]
        report = services.ingestion.ingest(
            parse_events(Generator(DATASETS["incident-drill"]).events()), actor_email="tests",
            origin="tests", file_format="generated", idempotency_key="fixture",
        )  # fmt: skip
        assert report.rejected == 0
        yield test_client


def _headers(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/token", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture(scope="module")
def as_admin(client: TestClient) -> dict[str, str]:
    return _headers(client, "admin@example.com")


@pytest.fixture(scope="module")
def as_analyst(client: TestClient) -> dict[str, str]:
    return _headers(client, "analyst@example.com")


@pytest.fixture(scope="module")
def as_viewer(client: TestClient) -> dict[str, str]:
    return _headers(client, "viewer@example.com")


@pytest.fixture(scope="module")
def services(client: TestClient) -> Services:
    found: Services = client.app.state.services  # type: ignore[attr-defined]
    return found


@pytest.fixture
def make(services: Services, tmp_path: Path) -> Any:
    (tmp_path / "secrets" / "default").mkdir(parents=True)
    (tmp_path / "secrets" / "default" / "token").write_text("Bearer good\n")
    (tmp_path / "import" / "default").mkdir(parents=True)

    def build(kind: str, **settings: Any) -> Runner:
        name = f"{kind} {uuid4().hex[:6]}"
        InputService(services.pg).save(InputData(name=name, kind=kind, settings=settings), "tests")
        row = services.pg.one("SELECT * FROM inputs WHERE name = %s", [name])
        assert row
        setup = Setup(tmp_path / "secrets", tmp_path / "import", "default", httpx.Client(timeout=5))
        return Runner(row, services.pg, services.pipeline, services.intel, services.assets, setup)

    return build


def count(services: Services, source: str) -> int:
    rows = services.db.query(f"SELECT count() FROM {services.db.analytics}.security_events "
                             "WHERE source_name = {n:String}", {"n": source}).rows  # fmt: skip
    return int(rows[0][0])
