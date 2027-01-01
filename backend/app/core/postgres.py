"""PostgreSQL access. Every transaction is bound to one tenant, and row-level security does the
rest: a query that forgets the tenant finds nothing of the others."""

import logging
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg import Cursor
from psycopg.rows import DictRow, dict_row
from psycopg_pool import ConnectionPool, PoolTimeout

from app.core.config import PostgresSettings
from app.core.errors import (
    ConflictError,
    DatabaseUnavailableError,
    NotFoundError,
    QueryFailedError,
    QueryTimeoutError,
)

logger = logging.getLogger(__name__)
Params = Sequence[Any] | dict[str, Any] | None
Pool = ConnectionPool[Any]


def _parameters(settings: PostgresSettings) -> dict[str, Any]:
    more = {}
    if "," in settings.postgres_host:
        # Of several servers, only the one that takes writes. A standby is passed over.
        more = {"target_session_attrs": "read-write"}
    return {
        **more,
        "host": settings.postgres_host, "port": settings.postgres_port,
        "dbname": settings.postgres_db, "user": settings.postgres_app_user,
        "password": settings.postgres_app_password.get_secret_value(), "connect_timeout": 5,
    }  # fmt: skip


def connect(settings: PostgresSettings) -> psycopg.Connection[Any]:
    """A connection of its own, for a lock that lasts as long as the process."""
    return psycopg.connect(**_parameters(settings), autocommit=True, keepalives_idle=10)


def open_pool(settings: PostgresSettings, size: int = 10) -> Pool:
    return ConnectionPool(
        min_size=0, max_size=size, timeout=5, open=True, kwargs={
            **_parameters(settings), "row_factory": dict_row,
            "options": "-c statement_timeout=30000",
        }, check=ConnectionPool.check_connection,
    )  # fmt: skip


class Postgres:
    def __init__(self, pool: Pool, tenant: str, hidden: Sequence[str] = ()) -> None:
        """`hidden` are the compartments of cases that the person is not in."""
        self.pool = pool
        self.tenant = tenant
        self.hidden = ",".join(hidden)

    @contextmanager
    def tx(self) -> Iterator[Cursor[DictRow]]:
        """One transaction. An exception rolls it back."""
        try:
            with self.pool.connection() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('app.tenant', %s, true), "
                    "set_config('app.hidden_compartments', %s, true)", [self.tenant, self.hidden])  # fmt: skip
                yield cursor
        except psycopg.errors.UniqueViolation as exc:
            raise ConflictError("This exists already.") from exc
        except psycopg.errors.ForeignKeyViolation as exc:
            raise NotFoundError("A record that this refers to does not exist.") from exc
        except psycopg.errors.QueryCanceled as exc:
            raise QueryTimeoutError("The query ran out of time.") from exc
        except (psycopg.OperationalError, PoolTimeout) as exc:
            logger.error("postgres_unavailable", extra={"error": type(exc).__name__})
            raise DatabaseUnavailableError(
                "The database is not reachable. Try again in a moment."
            ) from exc
        except psycopg.Error as exc:
            logger.error("postgres_failed", extra={"error": str(exc)[:300]})
            raise QueryFailedError("The database rejected the query.") from exc

    def all(self, sql: str, params: Params = None) -> list[DictRow]:
        with self.tx() as cursor:
            return cursor.execute(sql, params).fetchall()

    def one(self, sql: str, params: Params = None) -> DictRow | None:
        with self.tx() as cursor:
            return cursor.execute(sql, params).fetchone()

    def run(self, sql: str, params: Params = None) -> int:
        with self.tx() as cursor:
            return cursor.execute(sql, params).rowcount
