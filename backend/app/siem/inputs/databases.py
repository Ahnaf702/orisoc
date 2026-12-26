"""SQL databases: new rows of a table or view.

Every engine gets the same query: the rows after the highest value seen so far, in the order of one
column that grows. Connections are read-only wherever the database knows such a thing. A view gives
any other selection."""

import ssl
from collections.abc import Callable
from contextlib import closing
from datetime import date, datetime
from typing import Any, Literal, Self

import psycopg
from psycopg import sql as pgsql
from pydantic import Field, model_validator

from app.siem.inputs.base import (
    Common,
    Fetched,
    Host,
    Input,
    InputError,
    Records,
    SecretName,
    first_line,
    plain,
    register,
)

Row = dict[str, Any]
# Words that databases use when a login was refused.
_LOGIN = ("password", "login failed", "authentication", "access denied", "ora-01017",
          "user name", "not authorized")  # fmt: skip


def _failed(engine: str, exc: Exception, *, show: bool = True) -> InputError:
    text = first_line(exc)
    lower = text.lower()
    kind: Literal["auth", "network", "data"] = "data"
    if any(word in lower for word in _LOGIN):
        kind = "auth"
    elif isinstance(exc, OSError | TimeoutError) or any(
        w in lower for w in ("connect", "timed out", "timeout", "refused", "resolve", "unreachable")
    ):
        kind = "network"
    detail = f": {text}" if show and text else ""
    return InputError(f"{engine}: {type(exc).__name__}{detail}", kind)


def _dicts(cursor: Any) -> list[Row]:
    names = [str(column[0]) for column in cursor.description]
    if all(name == name.upper() for name in names):  # Oracle and Firebird: nobody chose that
        names = [name.lower() for name in names]
    return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]


def _remember(value: Any) -> dict[str, Any]:
    """A position that survives JSON: a time has to come back as a time."""
    kind = "datetime" if isinstance(value, datetime) else "date" if isinstance(value, date) else ""
    return {"after": plain(value), **({"kind": kind} if kind else {})}


def _recall(position: dict[str, Any]) -> Any:
    after = position.get("after")
    if after is None or not position.get("kind"):
        return after
    parsed = datetime.fromisoformat(str(after))
    return parsed.date() if position["kind"] == "date" else parsed


@register
class SqlInput(Input):
    kind = "sql"
    title = "SQL database (PostgreSQL, MySQL, SQL Server, Oracle and others)"
    version = 2  # more engines

    class Settings(Common):
        engine: Literal[
            "postgresql", "mysql", "mariadb", "cockroachdb", "mssql", "oracle", "firebird",
            "clickhouse", "sqlite",
        ]  # fmt: skip
        host: Host | Literal[""] = ""  # not for SQLite
        port: int = Field(default=0, ge=0, le=65535)  # 0: the usual one
        # Oracle: the service name. Firebird: path or alias. SQLite: a file in the import folder.
        database: str = Field(min_length=1, max_length=200, pattern=r"^[^\x00-\x1f;?#]+$")
        username: str = Field(default="", max_length=100)
        password_file: SecretName = ""
        table: str = Field(pattern=r"^[A-Za-z0-9_]{1,100}(\.[A-Za-z0-9_]{1,100}){0,2}$")
        cursor_column: str = Field(pattern=r"^[A-Za-z0-9_]{1,100}$")  # grows with every new row
        use_tls: bool = True

        @model_validator(mode="after")
        def _needs(self) -> Self:
            if self.engine != "sqlite" and not (self.host and self.username):
                raise ValueError("host and username are needed for this database")
            return self

    def fetch(self, position: dict[str, Any]) -> Fetched:
        reader: Callable[[Any], list[Row]] = getattr(self, f"_{self.s.engine}")
        rows = reader(_recall(position))
        records: Records = [{k: plain(v) for k, v in row.items()} for row in rows]
        if rows:
            wanted = self.s.cursor_column.lower()
            last = next((v for k, v in rows[-1].items() if k.lower() == wanted), None)
            if last is None:
                raise InputError(f"The column {self.s.cursor_column} is empty.", "data")
            position = _remember(last)
        return Fetched(records, position, more=len(records) == self.s.batch)

    def _query(self, quote: str, after: Any, mark: str, *, limit: str = "limit") -> str:
        """For engines without a composer. The settings only allow letters, digits and _."""
        s = self.s
        table = ".".join(f"{quote[0]}{part}{quote[-1]}" if quote else part
                         for part in s.table.split("."))  # fmt: skip
        column = f"{quote[0]}{s.cursor_column}{quote[-1]}" if quote else s.cursor_column
        where = f"WHERE {column} > {mark} " if after is not None else ""
        top = f"TOP {int(s.batch)} " if limit == "top" else ""
        end = {"limit": f" LIMIT {int(s.batch)}", "top": "",
               "fetch": f" FETCH FIRST {int(s.batch)} ROWS ONLY"}[limit]  # fmt: skip
        return f"SELECT {top}* FROM {table} {where}ORDER BY {column}{end}"

    # --- engines ---

    def _postgresql(self, after: Any, name: str = "PostgreSQL", port: int = 5432) -> list[Row]:
        s = self.s
        table, column = pgsql.Identifier(*s.table.split(".")), pgsql.Identifier(s.cursor_column)
        where = (
            pgsql.SQL("WHERE {} > %(after)s").format(column) if after is not None else pgsql.SQL("")
        )
        query = pgsql.SQL("SELECT * FROM {} {} ORDER BY {} LIMIT %(limit)s").format(
            table, where, column
        )
        try:
            with psycopg.connect(
                host=s.host, port=s.port or port, dbname=s.database, user=s.username,
                password=self.setup.secret(s.password_file), connect_timeout=10,
                sslmode="require" if s.use_tls else "prefer", row_factory=psycopg.rows.dict_row,
                options="-c default_transaction_read_only=on -c statement_timeout=30000",
            ) as connection:  # fmt: skip
                return connection.execute(query, {"after": after, "limit": s.batch}).fetchall()
        except psycopg.Error as exc:
            raise _failed(name, exc) from exc

    def _cockroachdb(self, after: Any) -> list[Row]:
        return self._postgresql(after, "CockroachDB", 26257)

    def _mysql(self, after: Any, name: str = "MySQL") -> list[Row]:
        import pymysql

        s = self.s
        try:
            connection = pymysql.connect(
                host=s.host, port=s.port or 3306, database=s.database, user=s.username,
                password=self.setup.secret(s.password_file), connect_timeout=10, read_timeout=30,
                cursorclass=pymysql.cursors.DictCursor,
                ssl=ssl.create_default_context() if s.use_tls else None,
            )  # fmt: skip
            with connection, connection.cursor() as cursor:
                cursor.execute("SET SESSION TRANSACTION READ ONLY")
                cursor.execute(self._query("`", after, "%s"), [after] if after is not None else [])
                return list(cursor.fetchall())
        except (pymysql.MySQLError, OSError) as exc:
            raise _failed(name, exc) from exc

    def _mariadb(self, after: Any) -> list[Row]:
        return self._mysql(after, "MariaDB")

    def _mssql(self, after: Any) -> list[Row]:
        import pytds

        s = self.s
        try:
            with pytds.connect(
                dsn=s.host, port=s.port or 1433, database=s.database, user=s.username,
                password=self.setup.secret(s.password_file), login_timeout=10, timeout=30,
                readonly=True, autocommit=True, appname="OriSOC",
                # Without a file with trusted certificates, the driver would not encrypt.
                cafile=ssl.get_default_verify_paths().cafile if s.use_tls else None,
            ) as connection, connection.cursor() as cursor:  # fmt: skip
                cursor.execute(
                    self._query("[]", after, "%s", limit="top"),
                    (after,) if after is not None else (),
                )
                return _dicts(cursor)
        except (pytds.Error, OSError) as exc:
            raise _failed("SQL Server", exc) from exc

    def _oracle(self, after: Any) -> list[Row]:
        import oracledb

        s = self.s
        oracledb.defaults.fetch_lobs = False
        try:
            with oracledb.connect(
                user=s.username, password=self.setup.secret(s.password_file), host=s.host,
                port=s.port or (2484 if s.use_tls else 1521), service_name=s.database,
                protocol="tcps" if s.use_tls else "tcp", tcp_connect_timeout=10,
            ) as connection:  # fmt: skip
                connection.call_timeout = 30_000
                with connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION READ ONLY")
                    cursor.execute(
                        self._query("", after, ":1", limit="fetch"),
                        [after] if after is not None else [],
                    )
                    return _dicts(cursor)
        except (oracledb.Error, OSError) as exc:
            raise _failed("Oracle", exc) from exc

    def _firebird(self, after: Any) -> list[Row]:
        """Firebird has its own encryption instead of TLS. It is always asked for."""
        import firebirdsql

        s = self.s
        try:
            with closing(
                firebirdsql.connect(
                    host=s.host, port=s.port or 3050, database=s.database, user=s.username,
                    password=self.setup.secret(s.password_file), timeout=30, wire_crypt=True,
                    isolation_level=firebirdsql.ISOLATION_LEVEL_READ_COMMITED_RO,
                )
            ) as connection, closing(connection.cursor()) as cursor:  # fmt: skip
                cursor.execute(
                    self._query("", after, "?", limit="fetch"), [after] if after is not None else []
                )
                return _dicts(cursor)
        except (firebirdsql.Error, OSError) as exc:
            raise _failed("Firebird", exc) from exc

    def _clickhouse(self, after: Any) -> list[Row]:
        import clickhouse_connect
        from clickhouse_connect.driver.exceptions import ClickHouseError

        s = self.s
        # The type comes from the value: ClickHouse compares it with the column.
        kind = {int: "Int64", float: "Float64", datetime: "DateTime64(6)", date: "Date"}
        mark = f"{{after:{kind.get(type(after), 'String')}}}"
        try:
            with clickhouse_connect.get_client(
                host=s.host, port=s.port or (8443 if s.use_tls else 8123), database=s.database,
                username=s.username, password=self.setup.secret(s.password_file),
                secure=s.use_tls, connect_timeout=10, send_receive_timeout=30,
                autogenerate_session_id=False, settings={"readonly": 2},
            ) as client:  # fmt: skip
                found = client.query(
                    self._query("`", after, mark),
                    parameters={"after": after} if after is not None else {},
                )
                return list(found.named_results())
        except (ClickHouseError, OSError) as exc:
            raise _failed("ClickHouse", exc) from exc

    def _sqlite(self, after: Any) -> list[Row]:
        """A file that another program writes, in the import folder of this tenant."""
        import sqlite3

        folder = (self.setup.folder / self.setup.tenant).resolve()
        path = (folder / self.s.database).resolve()
        if not path.is_relative_to(folder) or not path.is_file():
            raise InputError(f"There is no file {self.s.database} in import/{self.setup.tenant}.",
                             "config")  # fmt: skip
        try:
            with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=10)) as db:
                cursor = db.execute(
                    self._query('"', after, "?"), [after] if after is not None else []
                )
                return _dicts(cursor)
        except sqlite3.Error as exc:
            raise _failed("SQLite", exc) from exc
