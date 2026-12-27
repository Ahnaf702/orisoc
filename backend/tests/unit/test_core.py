import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
from clickhouse_connect.driver.exceptions import DatabaseError, OperationalError
from pydantic import ValidationError

from app.cli.migrate import migration_files, split_statements
from app.core.clickhouse import translate_error
from app.core.config import AdminSettings, Settings
from app.core.logging import JsonFormatter
from app.services.semantic import (
    Filters,
    TimeRange,
    bucket_start,
    buckets,
    choose_interval,
    plan_source,
)
from app.services.users import ROLE_PERMISSIONS

SECRET = "x" * 40


def test_split_statements_respects_quotes_and_comments() -> None:
    sql = "SELECT ';' -- not; here\n; /* ; */ SELECT 'it''s; ok', 'a\\';b';\n\n"
    assert split_statements(sql) == ["SELECT ';'", "SELECT 'it''s; ok', 'a\\';b'"]


def test_migration_files_are_ordered() -> None:
    names = [f.name for f in migration_files(AdminSettings().migrations_dir)]
    assert names == sorted(names)
    assert [n[:4] for n in names] == [f"{i:04d}" for i in range(1, len(names) + 1)]


def test_settings_refuse_weak_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    # Settings also read the environment, so a developer's own values must not change the result.
    for name in ("CLICKHOUSE_INGEST_PASSWORD", "POSTGRES_APP_PASSWORD", "SEED_DEMO_USERS",
                 "DEMO_PASSWORD", "APP_ENV"):  # fmt: skip
        monkeypatch.delenv(name, raising=False)
    strong = {
        "app_env": "production", "jwt_secret": SECRET, "cookie_secure": True,
        "clickhouse_rw_password": "a", "clickhouse_ro_password": "a",
        "clickhouse_ai_password": "b", "clickhouse_ingest_password": "c",
        "postgres_app_password": "d", "seed_demo_users": False,
    }  # fmt: skip
    Settings(**strong)  # every value is set, so nothing is refused
    with pytest.raises(ValidationError, match="JWT_SECRET"):
        Settings(jwt_secret="short")
    with pytest.raises(ValidationError, match="CLICKHOUSE_RW_PASSWORD"):
        Settings(**strong | {"clickhouse_rw_password": "change-me-rw"})
    with pytest.raises(ValidationError, match="POSTGRES_APP_PASSWORD"):
        Settings(**strong | {"postgres_app_password": ""})
    with pytest.raises(ValidationError, match="SEED_DEMO_USERS"):
        Settings(**strong | {"seed_demo_users": True, "demo_password": "demo-password"})


def test_roles_build_on_each_other() -> None:
    assert ROLE_PERMISSIONS["viewer"] < ROLE_PERMISSIONS["analyst"] < ROLE_PERMISSIONS["admin"]
    assert "assistant:use" not in ROLE_PERMISSIONS["viewer"]


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (DatabaseError("Code: 159. DB::Exception: Timeout"), 504),
        (DatabaseError("Code: 158. DB::Exception: too many rows"), 422),
        (DatabaseError("Code: 241. DB::Exception: memory"), 422),
        (DatabaseError("Code: 47. DB::Exception: secret_table"), 422),
        (OperationalError("Connection refused"), 503),
    ],
)
def test_database_errors_are_translated(error: Exception, status: int) -> None:
    translated = translate_error(error)
    assert translated.status_code == status
    assert "secret_table" not in translated.message


NOW = datetime(2026, 6, 17, 13, 45, tzinfo=UTC)  # a Wednesday


def span(**delta: float) -> TimeRange:
    return TimeRange(start=NOW - timedelta(**delta), end=NOW)


def test_long_ranges_align_to_hours_and_use_the_rollup() -> None:
    aligned = span(days=7).aligned()
    assert aligned.start.minute == 0
    assert aligned.end == datetime(2026, 6, 17, 14, tzinfo=UTC)
    assert plan_source("a", aligned, Filters(country=["US"])).is_rollup
    assert not plan_source("a", aligned, Filters(plan=["pro"])).is_rollup
    assert not plan_source("a", aligned, Filters(), ("product",)).is_rollup
    assert not plan_source("a", span(hours=1).aligned(), Filters()).is_rollup


def test_filter_values_are_bound_not_inlined() -> None:
    source = plan_source("a", span(days=2), Filters(country=["' OR 1=1 --"]))
    assert "OR 1=1" not in source.where
    assert source.params["f_country"] == ["' OR 1=1 --"]


def test_intervals_and_buckets() -> None:
    assert choose_interval(span(hours=1), None) == "minute"
    assert choose_interval(span(days=2), None) == "hour"
    assert choose_interval(span(days=30), None) == "day"
    assert choose_interval(span(days=365), None) == "week"
    assert bucket_start(NOW, "week") == datetime(2026, 6, 15, tzinfo=UTC)
    assert len(buckets(span(days=2), "day")) == 3


def test_time_range_rules() -> None:
    with pytest.raises(ValidationError):
        TimeRange(start=NOW, end=NOW)
    with pytest.raises(ValidationError):
        TimeRange(start=NOW - timedelta(days=1000), end=NOW)


def test_logs_are_json() -> None:
    record = logging.LogRecord("a", logging.INFO, "f", 1, "hello %s", ("you",), None)
    record.status = 200
    entry = json.loads(JsonFormatter().format(record))
    assert entry["message"] == "hello you"
    assert entry["status"] == 200
