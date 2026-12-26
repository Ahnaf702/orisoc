"""The SQL and SNMP inputs against real servers.

Start them with `docker compose -f docker-compose.test.yml --profile databases up -d --build`, and
set TEST_DATABASES=1. Without it these tests are skipped.

SQL Server and Oracle are not started for you, because their images need you to accept a licence.
If you have a server, set TEST_MSSQL or TEST_ORACLE to host:port:database:user:password. The user
must be allowed to create a table.
"""

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from app.api.deps import Services
from app.siem.inputs import InputError
from tests.integration.conftest import ACCOUNTS, count

PASSWORD = "test-only-password"
needs_servers = pytest.mark.skipif(
    not os.environ.get("TEST_DATABASES"), reason="TEST_DATABASES is not set"
)
ROWS = [(i, f"2026-12-25 10:0{i}:00", "bob", "203.0.113.7", "login failed") for i in range(1, 8)]
COLUMNS = (
    "id INTEGER, happened_at {time}, username VARCHAR(50), src_ip VARCHAR(45), message VARCHAR(200)"
)


def _wait(connect: Any) -> Any:
    for _ in range(60):
        try:
            return connect()
        except Exception as exc:
            problem = exc
            time.sleep(1)
    raise AssertionError(f"The database did not start: {problem}")


def _fill(connection: Any, time_type: str, mark: str, table: str = "audit_log") -> None:
    cursor = connection.cursor()
    try:
        cursor.execute(f"DROP TABLE {table}")
        connection.commit()
    except Exception:
        connection.rollback()
    cursor.execute(f"CREATE TABLE {table} ({COLUMNS.format(time=time_type)})")
    connection.commit()
    marks = ", ".join(mark.replace("#", str(i + 1)) for i in range(5))
    for row in ROWS:
        cursor.execute(f"INSERT INTO {table} VALUES ({marks})", row)
    connection.commit()
    connection.close()


def position(services: Services, runner: Any) -> dict[str, Any]:
    row = services.pg.one("SELECT position FROM inputs WHERE id = %s", [runner.id])
    assert row
    found: dict[str, Any] = row["position"]
    return found


def _check(services: Services, make: Any, secret: Path, password: str, **settings: Any) -> None:
    (secret / "db").write_text(password)
    for column in ("id", "happened_at"):  # numbers and times are both remembered
        runner = make("sql", password_file="db", table="audit_log", cursor_column=column, batch=3,
                      use_tls=False, **settings)  # fmt: skip
        assert [runner.step() for _ in range(4)] == [True, True, False, False]
        assert count(services, runner.name) == 7, column
    event = services.logs.db.query(
        f"SELECT user, src_ip, outcome FROM {services.db.analytics}.security_events "
        "WHERE source_name = {n:String} LIMIT 1", {"n": runner.name},
    ).rows[0]  # fmt: skip
    assert event == ("bob", "203.0.113.7", "failure")
    (secret / "wrong").write_text("not-the-password")
    refused = make("sql", password_file="wrong", table="audit_log", cursor_column="id",
                   use_tls=False, **settings)  # fmt: skip
    with pytest.raises(InputError) as caught:
        refused.step()
    assert caught.value.kind == "auth", str(caught.value)
    assert "not-the-password" not in str(caught.value)


@pytest.fixture
def secrets(tmp_path: Path, make: Any) -> Path:
    return tmp_path / "secrets" / "default"


@needs_servers
def test_mariadb(services: Services, make: Any, secrets: Path) -> None:
    import pymysql

    _fill(_wait(lambda: pymysql.connect(host="127.0.0.1", port=13306, user="root",
                                        password=PASSWORD, database="shop")), "DATETIME", "%s")  # fmt: skip
    _check(services, make, secrets, PASSWORD, engine="mariadb", host="127.0.0.1", port=13306,
           database="shop", username="root")  # fmt: skip


@needs_servers
def test_firebird(services: Services, make: Any, secrets: Path) -> None:
    import firebirdsql

    settings = {"host": "127.0.0.1", "port": 13050, "database": "/var/lib/firebird/data/shop.fdb"}
    _fill(_wait(lambda: firebirdsql.connect(user="reader", password=PASSWORD, **settings)),
          "TIMESTAMP", "?")  # fmt: skip
    _check(services, make, secrets, PASSWORD, engine="firebird", username="reader", **settings)


@needs_servers
def test_cockroachdb(services: Services, make: Any, secrets: Path) -> None:
    import psycopg

    where = {"host": "127.0.0.1", "port": 26257}
    _fill(
        _wait(lambda: psycopg.connect(dbname="defaultdb", user="root", **where)), "TIMESTAMP", "%s"
    )
    (secrets / "db").write_text("unused")  # an insecure node asks for no password
    runner = make("sql", engine="cockroachdb", database="defaultdb", username="root", batch=3,
                  password_file="db", table="audit_log", cursor_column="id", use_tls=False,
                  **where)  # fmt: skip
    assert [runner.step() for _ in range(3)] == [True, True, False]
    assert count(services, runner.name) == 7


def test_clickhouse(services: Services, make: Any, secrets: Path, admin: Any) -> None:
    admin.command("DROP TABLE IF EXISTS it_app.audit_log")
    admin.command("CREATE TABLE it_app.audit_log (id Int32, happened_at DateTime, username String, "
                  "src_ip String, message String) ENGINE = MergeTree ORDER BY id")  # fmt: skip
    admin.command("INSERT INTO it_app.audit_log VALUES " + ", ".join(str(r) for r in ROWS))
    admin.command("GRANT SELECT ON it_app.audit_log TO it_rw")
    settings = services.settings
    _check(services, make, secrets, ACCOUNTS["clickhouse_rw_password"].get_secret_value(),
           engine="clickhouse", host=settings.clickhouse_host, port=settings.clickhouse_port,
           database="it_app", username="it_rw")  # fmt: skip


def test_sqlite(services: Services, make: Any, tmp_path: Path) -> None:
    _fill(sqlite3.connect(tmp_path / "import" / "default" / "app.db"), "TEXT", "?")
    runner = make("sql", engine="sqlite", database="app.db", table="audit_log", cursor_column="id",
                  batch=3)  # fmt: skip
    assert [runner.step() for _ in range(3)] == [True, True, False]
    assert count(services, runner.name) == 7
    for outside in ("../../secrets/default/token", "missing.db"):
        bad = make("sql", engine="sqlite", database=outside, table="audit_log", cursor_column="id")
        with pytest.raises(InputError, match="There is no file"):
            bad.step()


@pytest.mark.parametrize("engine", ["mssql", "oracle"])
def test_servers_with_a_licence(
    services: Services, make: Any, secrets: Path, engine: str
) -> None:  # fmt: skip
    address = os.environ.get(f"TEST_{engine.upper()}", "")
    if not address:
        pytest.skip(f"TEST_{engine.upper()} is not set")
    host, port, database, user, password = address.split(":", 4)
    if engine == "mssql":
        import pytds

        connection = pytds.connect(
            dsn=host, port=int(port), database=database, user=user, password=password
        )
        _fill(connection, "DATETIME2", "%s")
    else:
        import oracledb

        connection = oracledb.connect(user=user, password=password, dsn=f"{host}:{port}/{database}")
        connection.cursor().execute(
            "ALTER SESSION SET NLS_TIMESTAMP_FORMAT = 'YYYY-MM-DD HH24:MI:SS'"
        )
        _fill(connection, "TIMESTAMP", ":#")
    _check(services, make, secrets, password, engine=engine, host=host, port=int(port),
           database=database, username=user)  # fmt: skip


@pytest.mark.parametrize(
    "engine", ["mssql", "oracle", "firebird", "mysql", "cockroachdb", "clickhouse"]
)
def test_a_server_that_does_not_answer(make: Any, secrets: Path, engine: str) -> None:
    (secrets / "db").write_text("x")
    runner = make("sql", engine=engine, host="127.0.0.1", port=9, database="x", username="x",
                  password_file="db", table="t", cursor_column="id", use_tls=False)  # fmt: skip
    with pytest.raises(InputError) as caught:
        runner.step()
    assert caught.value.kind == "network", str(caught.value)


@needs_servers
def test_snmp(services: Services, make: Any, secrets: Path) -> None:
    (secrets / "community").write_text("test-community")
    (secrets / "auth").write_text("test-auth-password")
    (secrets / "privacy").write_text("test-privacy-password")
    v3 = {"version": "3", "username": "poller", "auth_file": "auth", "privacy_file": "privacy"}
    for login in ({"version": "2c", "community_file": "community"}, v3):
        runner = make("snmp", hosts=["127.0.0.1"], port=10161, **login)
        runner.step()
        runner.step()
        row = services.db.query(
            f"SELECT source_type, host, event_code FROM {services.db.analytics}.security_events "
            "WHERE source_name = {n:String}", {"n": runner.name},
        ).rows  # fmt: skip
        assert row == [("snmp_poll", "sw-core-1", "snmp_values")] * 2
        assert any(
            k.startswith("interface_status.")
            for k in position(services, runner)["watched"]["127.0.0.1"]
        )
    (secrets / "auth").write_text("another-password")
    refused = make("snmp", hosts=["127.0.0.1"], port=10161, **v3)
    with pytest.raises(InputError) as caught:
        refused.step()
    assert caught.value.kind == "auth", str(caught.value)
    silent = make("snmp", hosts=["127.0.0.1"], port=9, version="2c", community_file="community")
    with pytest.raises(InputError) as caught:
        silent.step()
    assert caught.value.kind == "network", str(caught.value)


def test_snmp_reports_changes(make: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = make("snmp", hosts=["10.0.9.9", "10.0.9.10"], username="poller", only_changes=True)
    answers: dict[str, Any] = {"10.0.9.9": ({"name": "sw1"}, {"interface_status.7": "1"}),
                               "10.0.9.10": InputError("10.0.9.10: No answer", "network")}  # fmt: skip

    async def ask(self: Any) -> dict[str, Any]:
        return answers

    monkeypatch.setattr(type(runner.input), "_ask_all", ask)
    first = runner.input.fetch({})
    assert [r["snmp_poll"] for r in first.records] == ["failed"], "one silent device is no failure"
    answers["10.0.9.9"] = ({"name": "sw1"}, {"interface_status.7": "2"})
    second = runner.input.fetch(first.position)
    assert second.records[0]["changed"] == {"interface_status.7": ["1", "2"]}
