"""ClickHouse access through four least-privilege accounts.

rw: inserts events and application metadata
ro: dashboards and the event explorer
ai: runs validated assistant queries, read-only, on allowlisted columns only
ingest: inserts security events; the only account that the log collector has
"""

import logging
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

import clickhouse_connect
from clickhouse_connect.driver import httputil
from clickhouse_connect.driver.client import Client
from clickhouse_connect.driver.exceptions import ClickHouseError, DatabaseError, OperationalError

from app.core.config import ClickHouseSettings
from app.core.errors import (
    AppError,
    DatabaseUnavailableError,
    QueryFailedError,
    QueryLimitError,
    QueryTimeoutError,
)

logger = logging.getLogger(__name__)

Account = Literal["rw", "ro", "ai", "ingest"]

_ERROR_CODE = re.compile(r"(?:Code:|error code)\s*(\d+)", re.IGNORECASE)
_TIMEOUT_CODES = {159, 160, 209}
# A server that lost the others: read-only tables, no coordination, or it is stopping.
_SERVER_IN_TROUBLE = {242, 319, 394, 999, 225, 236}
_LIMIT_CODES = {158, 191, 201, 202, 241, 307, 396}
_LIMIT_MESSAGES = {
    158: "The query would read too many rows. Narrow the time range or add filters.",
    307: "The query would read too much data. Narrow the time range or add filters.",
    191: "The query produced too many rows.",
    396: "The query produced too many rows.",
    201: "The hourly query quota is used up. Try again later.",
    202: "Too many queries are running. Try again in a moment.",
    241: "The query needed more memory than allowed. Narrow the time range or add filters.",
}


@dataclass(frozen=True)
class Result:
    columns: list[str]
    types: list[str]
    rows: list[tuple[Any, ...]]
    elapsed_ms: float
    rows_read: int
    query_id: str

    def dicts(self) -> list[dict[str, Any]]:
        return [dict(zip(self.columns, row, strict=True)) for row in self.rows]


def error_code(exc: Exception) -> int | None:
    match = _ERROR_CODE.search(str(exc))
    return int(match.group(1)) if match else None


def _never_sent(exc: Exception) -> bool:
    return bool(re.search(r"NewConnectionError|Connection refused|NameResolution|ConnectTimeout",
                          str(exc)))  # fmt: skip


def translate_error(exc: Exception) -> AppError:
    """Map a driver error to one that reveals no server internals."""
    code = error_code(exc)
    if code in _TIMEOUT_CODES:
        return QueryTimeoutError("The query ran out of time. Narrow the time range or add filters.")
    if code in _LIMIT_CODES:
        return QueryLimitError(_LIMIT_MESSAGES[code])
    if code is None or (isinstance(exc, OperationalError) and not isinstance(exc, DatabaseError)):
        return DatabaseUnavailableError("The database is not reachable. Try again in a moment.")
    return QueryFailedError("The database rejected the query.", details={"clickhouse_code": code})


class Database:
    def __init__(self, settings: ClickHouseSettings) -> None:
        self.settings = settings
        self.analytics = settings.analytics_db
        self.app = settings.app_db
        self._clients: dict[Account, Client] = {}
        self._lock = threading.Lock()
        # Of several servers, all work goes to one until it fails. So everybody reads what was
        # written a moment before.
        self.hosts = [h.strip() for h in settings.clickhouse_host.split(",") if h.strip()]
        self._host = 0

    def client(self, account: Account) -> Client:
        with self._lock:
            if account not in self._clients:
                self._clients[account] = self._connect_any(account)
            return self._clients[account]

    def _connect_any(self, account: Account) -> Client:
        for attempt in range(len(self.hosts)):
            try:
                return self._connect(account)
            except DatabaseUnavailableError:
                if attempt == len(self.hosts) - 1:
                    raise
                self._switch()
        raise DatabaseUnavailableError("No server of ClickHouse is set.")

    def _switch(self) -> None:
        self._host = (self._host + 1) % len(self.hosts)
        self._clients.clear()  # not closed: another thread can be in the middle of an answer
        logger.warning("clickhouse_server_changed", extra={"host": self.hosts[self._host]})

    def _failed(self, client: Client, exc: Exception) -> bool:
        """After an error: is there another server to ask?"""
        if len(self.hosts) < 2 or (not isinstance(
            translate_error(exc), DatabaseUnavailableError
        ) and error_code(exc) not in _SERVER_IN_TROUBLE):  # fmt: skip
            return False
        with self._lock:
            if client in self._clients.values():  # nobody else has switched yet
                self._switch()
        return True

    def _connect(self, account: Account) -> Client:
        s = self.settings
        user, password, timeout = {
            "rw": (s.clickhouse_rw_user, s.clickhouse_rw_password, 120),
            "ro": (
                s.clickhouse_ro_user,
                s.clickhouse_ro_password,
                s.dashboard_max_execution_seconds + 5,
            ),
            "ai": (s.clickhouse_ai_user, s.clickhouse_ai_password, s.ai_max_execution_seconds + 5),
            "ingest": (s.clickhouse_ingest_user, s.clickhouse_ingest_password, 60),
        }[account]
        try:
            return clickhouse_connect.get_client(
                host=self.hosts[self._host],
                port=s.clickhouse_port,
                secure=s.clickhouse_secure,
                username=user,
                password=password.get_secret_value(),
                connect_timeout=5,
                send_receive_timeout=timeout,
                tz_mode="aware",  # otherwise JSON times lose "Z" and browsers read them as local
                autogenerate_session_id=False,  # no session, so threads can share the client
                # A pool of our own ignores the driver's certificate options, so it gets them here.
                pool_mgr=httputil.get_pool_manager(
                    ca_cert=s.clickhouse_ca_file or None, maxsize=32
                ),
            )
        except ClickHouseError as exc:
            logger.error("clickhouse_connect_failed", extra={"account": account, "error": str(exc)})
            raise DatabaseUnavailableError(
                "The database is not reachable. Try again in a moment."
            ) from exc

    def prepare(self, sql: str) -> str:
        """Searches can name a list, whose table is in the database of the application."""
        return sql.replace("__app__.", f"{self.app}.")

    def only(self, sources: Sequence[str] | None, hidden: Sequence[str]) -> "LimitedDatabase":
        return LimitedDatabase(self.settings, sources, hidden)

    def query(
        self,
        sql: str,
        parameters: dict[str, Any] | None = None,
        *,
        account: Account = "ro",
    ) -> Result:
        sql = self.prepare(sql)
        try:
            client = self.client(account)
            try:
                result = client.query(sql, parameters=parameters)
            except ClickHouseError as exc:
                if not self._failed(client, exc):
                    raise
                result = self.client(account).query(sql, parameters=parameters)
        except ClickHouseError as exc:
            logger.warning(
                "clickhouse_query_failed",
                extra={
                    "account": account,
                    "clickhouse_code": error_code(exc),
                    "error": str(exc)[:500],
                },
            )
            raise translate_error(exc) from exc
        summary = result.summary or {}
        return Result(
            columns=list(result.column_names),
            types=[t.name for t in result.column_types],
            rows=[tuple(r) for r in result.result_rows],
            elapsed_ms=round(int(summary.get("elapsed_ns", 0)) / 1e6, 2),
            rows_read=int(summary.get("read_rows", 0)),
            query_id=result.query_id,
        )

    def insert(
        self,
        table: str,
        rows: Sequence[Sequence[Any]],
        columns: Sequence[str],
        *,
        dedup_token: str | None = None,
        batch_small_writes: bool = False,
        account: Account = "rw",
    ) -> None:
        """Insert rows. A repeated dedup_token is ignored, in the table and in its rollups."""
        settings: dict[str, Any] = {}
        if dedup_token:
            settings = {
                "insert_deduplicate": 1,
                "insert_deduplication_token": dedup_token,
                "deduplicate_blocks_in_dependent_materialized_views": 1,
            }
        if batch_small_writes:
            # The server groups small writes into one part, and still confirms each one.
            settings = {"async_insert": 1, "wait_for_async_insert": 1}
        try:
            client = self.client(account)
            try:
                client.insert(table, rows, column_names=list(columns), settings=settings)
            except ClickHouseError as exc:
                # Without a token, only what surely never arrived is sent again.
                if not self._failed(client, exc) or not (dedup_token or _never_sent(exc)):
                    raise
                self.client(account).insert(
                    table, rows, column_names=list(columns), settings=settings
                )
        except ClickHouseError as exc:
            logger.error(
                "clickhouse_insert_failed", extra={"table": table, "error": str(exc)[:500]}
            )
            raise translate_error(exc) from exc

    def close(self) -> None:
        with self._lock:
            for client in self._clients.values():
                client.close()
            self._clients.clear()


class LimitedDatabase(Database):
    """The same database for somebody who sees only some sources, or not every field.

    Each query reads from a selection in place of the table of events, whoever wrote the query. The
    other tables of events hold totals of all sources, so a query on one of them is refused.
    """

    def __init__(
        self, settings: ClickHouseSettings, sources: Sequence[str] | None, hidden: Sequence[str]
    ) -> None:
        super().__init__(settings)
        self._table = re.compile(rf"(?<![\w.`]){re.escape(self.analytics)}\.(\w+)")
        columns = [h for h in hidden if not h.startswith("fields.")]
        inner = [h.removeprefix("fields.") for h in hidden if h.startswith("fields.")]
        replaced = [f"{_empty(c)} AS {c}" for c in columns]
        if inner and "fields" not in columns:
            names = ", ".join(_text(n) for n in inner)
            replaced.append(f"mapFilter((k, v) -> k NOT IN ({names}), fields) AS fields")
        shown = f"* REPLACE ({', '.join(replaced)})" if replaced else "*"
        where = ""
        if sources is not None:
            names = ", ".join(_text(s) for s in sources) or "''"
            where = f" WHERE source_name IN ({names})"
        self._selection = f"(SELECT {shown} FROM {self.analytics}.security_events{where})"

    def prepare(self, sql: str) -> str:
        def replace(match: re.Match[str]) -> str:
            if match[1] != "security_events":
                raise QueryFailedError(
                    "This view is made from all log sources, and you see only some."
                )
            return self._selection

        return self._table.sub(replace, super().prepare(sql))


def _text(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _empty(column: str) -> str:
    """A value of the same type that says nothing."""
    return f"defaultValueOfArgumentType({column})"
