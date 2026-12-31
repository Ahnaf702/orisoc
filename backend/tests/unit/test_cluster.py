"""Two servers of ClickHouse, without a server: which one is asked, and what the tables become."""

from typing import Any

import pytest
from clickhouse_connect.driver.exceptions import DatabaseError, OperationalError

from app.cli.migrate import replicated
from app.core.clickhouse import Database
from app.core.config import AdminSettings
from app.core.errors import AppError, DatabaseUnavailableError


class Server:
    def __init__(self, name: str) -> None:
        self.name, self.asked, self.error = name, 0, None

    def query(self, sql: str, parameters: Any = None) -> Any:
        self.asked += 1
        if self.error:
            raise self.error
        return type("R", (), {
            "summary": {}, "column_names": ["name"], "column_types": [],
            "result_rows": [(self.name,)], "query_id": "",
        })()  # fmt: skip


@pytest.fixture
def servers(monkeypatch: pytest.MonkeyPatch) -> tuple[Database, dict[str, Server]]:
    found = {"one": Server("one"), "two": Server("two")}
    down: set[str] = set()

    def connect(self: Database, account: str) -> Server:
        name = self.hosts[self._host]
        if name in down:
            raise DatabaseUnavailableError("down")
        return found[name]

    monkeypatch.setattr(Database, "_connect", connect)
    db = Database(AdminSettings(clickhouse_host="one, two"))
    db.down = down  # type: ignore[attr-defined]
    return db, found


def test_all_work_goes_to_one_server_until_it_fails(servers: Any) -> None:
    db, found = servers
    assert [db.query("SELECT 1").rows[0][0] for _ in range(3)] == ["one"] * 3
    found["one"].error = OperationalError("connection refused")
    assert db.query("SELECT 1").rows == [("two",)]
    found["one"].error = None
    assert db.query("SELECT 1").rows == [("two",)], "it does not jump back"


def test_a_wrong_query_is_not_a_reason_to_change(servers: Any) -> None:
    db, found = servers
    found["one"].error = DatabaseError("Code: 47. DB::Exception: Unknown identifier")
    with pytest.raises(AppError):
        db.query("SELECT nothing")
    assert found["two"].asked == 0


def test_a_server_that_is_down_at_the_start(servers: Any) -> None:
    db, _ = servers
    db.down.add("one")
    assert db.query("SELECT 1").rows == [("two",)]
    db.down.add("two")
    db._clients.clear()
    with pytest.raises(DatabaseUnavailableError):
        db.query("SELECT 1")


def test_tables_of_a_cluster() -> None:
    text = "CREATE TABLE a (x Int8) ENGINE = ReplacingMergeTree(v) SETTINGS non_replicated_deduplication_window = 9"
    assert "ENGINE = ReplicatedReplacingMergeTree(v)" in replicated(text)
    assert " replicated_deduplication_window = 9" in replicated(text)
    assert "'/orisoc/databases/app'" in replicated("CREATE DATABASE IF NOT EXISTS app;")
