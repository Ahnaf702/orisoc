"""Inputs that fetch: message queues, databases, files, APIs, threat feeds and inventories.

Usage: python -m app.siem.inputs           run the service
       python -m app.siem.inputs --check   exit with 0 when it is healthy

An input is a class with a settings model and one method, fetch(), which returns records and the
position to go on from. The position is stored after the records. When the service stops in
between, the same records come again with the same batch id, and ClickHouse ignores them.

Passwords are never stored in the database. A setting such as password_file names a file in
SECRETS_DIR on the server.
"""

import asyncio
import fnmatch
import ftplib
import hashlib
import io
import json
import logging
import re
import signal
import ssl
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal
from uuid import UUID, uuid5

import httpx
import psycopg
from psycopg import sql as pgsql
from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from app.core.clickhouse import Database
from app.core.config import InputSettings
from app.core.errors import AppError, BadRequestError, ConflictError, NotFoundError
from app.core.logging import configure_logging
from app.core.postgres import Postgres, open_pool
from app.core.tenants import TenantService, scoped
from app.siem.assets import AssetService
from app.siem.intel import (
    IndicatorRecord,
    IntelService,
    classify_value,
    values_in_pattern,
)
from app.siem.pipeline import NAMESPACE, Incoming, Source, content_token, expand, split_body
from app.siem.sources import PipelineRuntime

logger = logging.getLogger("inputs")
HEALTH_FILE = Path("/tmp/inputs.ok")  # noqa: S108  # private to the container
FILE_NAME = r"^[A-Za-z0-9][\w.-]{0,99}$"
SecretName = Annotated[str, StringConstraints(pattern=rf"{FILE_NAME}|^$")]
Host = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9.:_-]{1,253}$")]
Url = Annotated[str, StringConstraints(pattern=r"^https?://[!-~]+$", max_length=2000)]
Records = list[str | dict[str, Any]]


class InputError(Exception):
    """The message is written for the administrator and holds no secrets."""


@dataclass
class Fetched:
    records: Records = field(default_factory=list)
    position: dict[str, Any] = field(default_factory=dict)
    more: bool = False  # there is more right now, so do not wait


class Common(BaseModel):
    model_config = ConfigDict(extra="forbid")
    parser: str = Field(default="auto", max_length=60)
    timezone: str = Field(default="UTC", max_length=60)
    retention_days: int = Field(default=90, ge=1, le=3650)
    interval_seconds: int = Field(default=60, ge=5, le=86_400)
    batch: int = Field(default=1000, ge=1, le=10_000)


@dataclass
class Setup:
    """What an input may use."""

    secrets: Path
    folder: Path
    tenant: str
    client: httpx.Client

    def secret(self, name: str) -> str:
        """Tenants have a folder of their own, so that they cannot name the files of others."""
        if not name:
            return ""
        path = self.secrets / self.tenant / name
        if not re.match(FILE_NAME, name) or not path.is_file():
            raise InputError(f"There is no file {name} in the folder secrets/{self.tenant}.")
        return path.read_text().strip()


class Input:
    kind: ClassVar[str]
    title: ClassVar[str]
    delivers: ClassVar[Literal["logs", "indicators", "assets"]] = "logs"
    Settings: ClassVar[type[Common]] = Common
    #: Raise it when stored settings or positions of an older version need a change.
    version: ClassVar[int] = 1

    def __init__(self, settings: Any, setup: Setup) -> None:
        self.s = settings
        self.setup = setup

    def fetch(self, position: dict[str, Any]) -> Fetched:
        raise NotImplementedError

    def stored(self) -> None:
        """Called after the records are safe, for queues that want to know."""

    def close(self) -> None:
        """Called when the input is changed or turned off."""


INPUTS: dict[str, type[Input]] = {}


def register[T: type[Input]](cls: T) -> T:
    INPUTS[cls.kind] = cls
    return cls


# --- message queues --------------------------------------------------------------------------


class _Loop:
    """An event loop in a thread, for clients that are asynchronous."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()

    def run(self, work: Any, seconds: float = 30) -> Any:
        return asyncio.run_coroutine_threadsafe(work, self.loop).result(seconds)

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)


@register
class KafkaInput(Input):
    kind, title = "kafka", "Apache Kafka"

    class Settings(Common):
        brokers: list[Host] = Field(min_length=1, max_length=20)
        topic: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,249}$")
        group: str = Field(default="vigitara", pattern=r"^[A-Za-z0-9_.-]{1,200}$")
        security: Literal["plaintext", "ssl", "sasl_ssl"] = "plaintext"
        username: str = Field(default="", max_length=200)
        password_file: SecretName = ""
        interval_seconds: int = Field(default=5, ge=5, le=3600)

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._loop = _Loop()
        self._consumer: Any = None

    async def _connect(self) -> Any:
        from aiokafka import AIOKafkaConsumer

        s, more = self.s, dict[str, Any]()
        if s.security != "plaintext":
            more["ssl_context"] = ssl.create_default_context()
        if s.security == "sasl_ssl":
            more |= {"sasl_mechanism": "PLAIN", "sasl_plain_username": s.username,
                     "sasl_plain_password": self.setup.secret(s.password_file)}  # fmt: skip
        consumer = AIOKafkaConsumer(
            s.topic, bootstrap_servers=s.brokers, group_id=f"{s.group}-{self.setup.tenant}",
            enable_auto_commit=False, auto_offset_reset="earliest",
            security_protocol=s.security.upper(), **more,
        )  # fmt: skip
        await consumer.start()
        return consumer

    def fetch(self, position: dict[str, Any]) -> Fetched:
        try:
            if self._consumer is None:
                self._consumer = self._loop.run(self._connect())
            found = self._loop.run(
                self._consumer.getmany(timeout_ms=2000, max_records=self.s.batch)
            )
        except InputError:
            raise
        except Exception as exc:
            self._reset()
            raise InputError(f"Kafka: {type(exc).__name__}") from exc
        records: Records = []
        offsets = dict(position.get("offsets", {}))
        for partition, messages in found.items():
            end = self._consumer.highwater(partition)
            if end is not None and end < offsets.get(str(partition.partition), 0):
                offsets[str(partition.partition)] = 0  # the topic was made again
            for message in messages:
                if message.offset < offsets.get(str(partition.partition), 0):
                    continue  # stored before, but not yet committed
                records += split_body(message.value or b"")
                offsets[str(partition.partition)] = message.offset + 1
        return Fetched(records, {"offsets": offsets}, more=bool(records))

    def stored(self) -> None:
        if self._consumer is not None:
            try:
                self._loop.run(self._consumer.commit())
            except Exception as exc:  # the position in our own database is enough
                logger.warning("kafka_commit_failed", extra={"error": type(exc).__name__})

    def _reset(self) -> None:
        if self._consumer is not None:
            try:
                self._loop.run(self._consumer.stop(), 10)
            except Exception as exc:
                logger.debug("kafka_stop_failed", extra={"error": type(exc).__name__})
            self._consumer = None

    def close(self) -> None:
        self._reset()
        self._loop.close()


@register
class NatsInput(Input):
    kind, title = "nats", "NATS JetStream"

    class Settings(Common):
        servers: list[Annotated[str, StringConstraints(pattern=r"^(nats|tls)://\S{3,500}$")]] = (
            Field(min_length=1, max_length=10)
        )
        stream: str = Field(pattern=r"^[A-Za-z0-9_-]{1,200}$")
        subject: str = Field(pattern=r"^[A-Za-z0-9_.*>-]{1,250}$")
        consumer: str = Field(default="vigitara", pattern=r"^[A-Za-z0-9_-]{1,200}$")
        username: str = Field(default="", max_length=200)
        password_file: SecretName = ""
        interval_seconds: int = Field(default=5, ge=5, le=3600)

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._loop = _Loop()
        self._client: Any = None
        self._subscription: Any = None
        self._waiting: list[Any] = []

    async def _connect(self) -> None:
        import nats

        login = {"user": self.s.username, "password": self.setup.secret(self.s.password_file)}
        self._client = await nats.connect(
            self.s.servers, connect_timeout=5, max_reconnect_attempts=2,
            **(login if self.s.username else {}),
        )  # fmt: skip
        self._subscription = await self._client.jetstream().pull_subscribe(
            self.s.subject, durable=f"{self.s.consumer}-{self.setup.tenant}", stream=self.s.stream
        )

    async def _pull(self) -> list[Any]:
        try:
            return list(await self._subscription.fetch(min(self.s.batch, 1000), timeout=2))
        except TimeoutError:
            return []

    async def _acknowledge(self) -> None:
        for message in self._waiting:
            await message.ack()

    def fetch(self, position: dict[str, Any]) -> Fetched:
        try:
            if self._client is None:
                self._loop.run(self._connect())
            self._waiting = self._loop.run(self._pull())
        except InputError:
            raise
        except Exception as exc:
            self._reset()
            raise InputError(f"NATS: {type(exc).__name__}") from exc
        last = int(position.get("sequence", 0))
        records: Records = []
        for message in self._waiting:
            sequence = message.metadata.sequence.stream
            # A first delivery with an old number comes from a stream that was made again.
            if sequence > last or message.metadata.num_delivered == 1:
                records += split_body(message.data)
                last = sequence
        return Fetched(records, {"sequence": last}, more=bool(records))

    def stored(self) -> None:
        try:
            self._loop.run(self._acknowledge())
        except Exception as exc:  # they come again, and the position skips them
            logger.warning("nats_ack_failed", extra={"error": type(exc).__name__})

    def _reset(self) -> None:
        if self._client is not None:
            try:
                self._loop.run(self._client.close(), 10)
            except Exception as exc:
                logger.debug("nats_close_failed", extra={"error": type(exc).__name__})
        self._client = self._subscription = None

    def close(self) -> None:
        self._reset()
        self._loop.close()


# --- databases and search engines --------------------------------------------------------------


def _plain(value: Any) -> Any:
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


@register
class SqlInput(Input):
    kind, title = "sql", "SQL database (PostgreSQL, MySQL, MariaDB)"

    class Settings(Common):
        engine: Literal["postgresql", "mysql"]
        host: Host
        port: int = Field(default=0, ge=0, le=65535)
        database: str = Field(max_length=100)
        username: str = Field(max_length=100)
        password_file: SecretName
        table: str = Field(pattern=r"^[A-Za-z0-9_]{1,100}(\.[A-Za-z0-9_]{1,100})?$")
        cursor_column: str = Field(pattern=r"^[A-Za-z0-9_]{1,100}$")  # grows with every new row
        use_tls: bool = True

    def fetch(self, position: dict[str, Any]) -> Fetched:
        after = position.get("after")
        rows = self._postgres(after) if self.s.engine == "postgresql" else self._mysql(after)
        records: Records = [{k: _plain(v) for k, v in row.items()} for row in rows]
        if records:
            after = _plain(rows[-1][self.s.cursor_column])
        return Fetched(records, {"after": after}, more=len(records) == self.s.batch)

    def _postgres(self, after: Any) -> list[dict[str, Any]]:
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
                host=s.host, port=s.port or 5432, dbname=s.database, user=s.username,
                password=self.setup.secret(s.password_file), connect_timeout=10,
                sslmode="require" if s.use_tls else "prefer", row_factory=psycopg.rows.dict_row,
                options="-c default_transaction_read_only=on -c statement_timeout=30000",
            ) as connection:  # fmt: skip
                return connection.execute(query, {"after": after, "limit": s.batch}).fetchall()
        except psycopg.Error as exc:
            raise InputError(f"PostgreSQL: {type(exc).__name__}: {_first_line(exc)}") from exc

    def _mysql(self, after: Any) -> list[dict[str, Any]]:
        import pymysql

        s = self.s
        table = ".".join(f"`{part}`" for part in s.table.split("."))  # the pattern allows only \w
        where = f"WHERE `{s.cursor_column}` > %(after)s" if after is not None else ""
        try:
            connection = pymysql.connect(
                host=s.host, port=s.port or 3306, database=s.database, user=s.username,
                password=self.setup.secret(s.password_file), connect_timeout=10, read_timeout=30,
                cursorclass=pymysql.cursors.DictCursor,
                ssl=ssl.create_default_context() if s.use_tls else None,
            )  # fmt: skip
            with connection, connection.cursor() as cursor:
                cursor.execute("SET SESSION TRANSACTION READ ONLY")
                cursor.execute(
                    f"SELECT * FROM {table} {where} ORDER BY `{s.cursor_column}` LIMIT %(limit)s",
                    {"after": after, "limit": s.batch},
                )
                return list(cursor.fetchall())
        except (pymysql.MySQLError, OSError) as exc:
            raise InputError(f"MySQL: {type(exc).__name__}") from exc


def _first_line(exc: Exception) -> str:
    return str(exc).strip().split("\n", 1)[0][:200]


class _Http(Input):
    """Shared by everything that asks a web server."""

    def _headers(self) -> dict[str, str]:
        name = getattr(self.s, "auth_header", "")
        secret = self.setup.secret(getattr(self.s, "auth_file", ""))
        return {name: secret} if name and secret else {}

    def _call(self, method: str, url: str, **more: Any) -> httpx.Response:
        headers = {**self._headers(), **more.pop("headers", {})}
        try:
            reply = self.setup.client.request(method, url, headers=headers, **more)
        except httpx.HTTPError as exc:
            raise InputError(f"No answer: {type(exc).__name__}") from exc
        if reply.status_code >= 300:
            raise InputError(f"The server answered with HTTP {reply.status_code}.")
        return reply

    def _json(self, method: str, url: str, **more: Any) -> Any:
        try:
            return self._call(method, url, **more).json()
        except ValueError as exc:
            raise InputError("The answer is not JSON.") from exc


class HttpSettings(Common):
    url: Url
    auth_header: str = Field(default="Authorization", pattern=r"^[A-Za-z0-9-]{1,60}$")
    auth_file: SecretName = ""  # the whole value, for example "Bearer abc"


@register
class ElasticInput(_Http):
    kind, title = "elasticsearch", "Elasticsearch and OpenSearch"

    class Settings(HttpSettings):
        index: str = Field(pattern=r"^[a-z0-9_.*,-]{1,250}$")
        time_field: str = Field(default="@timestamp", pattern=r"^[A-Za-z0-9_@.]{1,100}$")
        query: str = Field(default="*", max_length=2000)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        s = self.s
        since = position.get("since") or (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        known = set(position.get("ids", []))
        body = {
            "size": s.batch, "sort": [{s.time_field: {"order": "asc", "format":
                                                      "strict_date_optional_time_nanos"}}],
            "query": {"bool": {"filter": [{"range": {s.time_field: {"gte": since}}},
                                          {"query_string": {"query": s.query}}]}},
        }  # fmt: skip
        answer = self._json("POST", f"{s.url.rstrip('/')}/{s.index}/_search", json=body)
        hits = answer.get("hits", {}).get("hits", [])
        records: Records = [h["_source"] for h in hits if h["_id"] not in known]
        if hits:
            since = str(hits[-1]["sort"][0])
            # Several documents can share the last moment, so their ids are remembered.
            same = [h["_id"] for h in hits if str(h["sort"][0]) == since]
            known = set(same) | (known if since == position.get("since") else set())
        return Fetched(
            records, {"since": since, "ids": sorted(known)}, more=len(records) == s.batch
        )


@register
class HttpInput(_Http):
    kind, title = "http", "Web API with JSON"

    class Settings(HttpSettings):
        items: str = Field(default="", pattern=r"^[A-Za-z0-9_.]{0,100}$")  # where the list is
        id_field: str = Field(pattern=r"^[A-Za-z0-9_.]{1,100}$")

    def fetch(self, position: dict[str, Any]) -> Fetched:
        data = self._json("GET", self.s.url)
        for part in filter(None, self.s.items.split(".")):
            data = data.get(part) if isinstance(data, dict) else None
        if not isinstance(data, list):
            raise InputError("The answer holds no list at this place.")
        known = list(position.get("ids", []))
        seen, records = set(known), list[str | dict[str, Any]]()
        for item in data:
            value: Any = item
            for part in self.s.id_field.split("."):
                value = value.get(part) if isinstance(value, dict) else None
            if value is None:
                raise InputError(f"A record has no field {self.s.id_field}.")
            if str(value) not in seen:
                seen.add(str(value))
                known.append(str(value))
                records.append(item)
        return Fetched(records, {"ids": known[-5000:]})


# --- files -----------------------------------------------------------------------------------


class _Files(Input):
    """Reads files that grow. The position holds how far each one was read, and how it began, so
    that a rotated file is read from its start again."""

    MAX_BYTES = 4 * 1024 * 1024

    def _list(self) -> list[tuple[str, int]]:
        raise NotImplementedError

    def _read(self, name: str, offset: int, size: int) -> bytes:
        raise NotImplementedError

    def fetch(self, position: dict[str, Any]) -> Fetched:
        files: dict[str, Any] = dict(position.get("files", {}))
        listed = self._list()
        for name, size in listed:
            offset, start = files.get(name, [0, ""])
            if size < offset or (offset and self._start(name, offset) != start):
                offset = 0
            if size == offset:
                continue
            data = self._read(name, offset, self.MAX_BYTES)
            complete = data.rfind(b"\n") + 1
            if not complete:
                if len(data) < self.MAX_BYTES:
                    continue  # the last line is still being written
                complete = len(data)
            files[name] = [offset + complete, self._start(name, offset + complete)]
            names = {n for n, _ in listed}
            files = {n: v for n, v in files.items() if n in names}
            return Fetched(split_body(data[:complete]), {"files": files}, more=True)
        return Fetched([], {"files": files})

    def _start(self, name: str, already_read: int) -> str:
        """Covers only what was read before, because the rest of a short file still changes."""
        beginning = self._read(name, 0, min(already_read, 1024))
        return hashlib.sha256(beginning).hexdigest()[:16]


@register
class FolderInput(_Files):
    kind, title = "folder", "Files in a folder, for example an NFS mount"

    class Settings(Common):
        folder: str = Field(default="", max_length=200, pattern=r"^[A-Za-z0-9_./ -]*$")
        pattern: str = Field(default="*.log", max_length=100, pattern=r"^[A-Za-z0-9_.*?\[\] -]+$")

    def _path(self) -> Path:
        base = (self.setup.folder / self.setup.tenant).resolve()
        path: Path = (base / self.s.folder).resolve()
        if not path.is_relative_to(base):
            raise InputError("The folder has to be inside the import folder of the tenant.")
        if not path.is_dir():
            raise InputError(
                f"The folder import/{self.setup.tenant}/{self.s.folder} does not exist."
            )
        return path

    def _list(self) -> list[tuple[str, int]]:
        found = [p for p in self._path().glob(self.s.pattern) if p.is_file() and not p.is_symlink()]
        return [(p.name, p.stat().st_size) for p in sorted(found, key=lambda p: p.stat().st_mtime)]

    def _read(self, name: str, offset: int, size: int) -> bytes:
        with (self._path() / name).open("rb") as file:
            file.seek(offset)
            return file.read(size)


@register
class FtpInput(_Files):
    kind, title = "ftp", "FTP and FTPS"

    class Settings(Common):
        host: Host
        port: int = Field(default=21, ge=1, le=65535)
        username: str = Field(default="anonymous", max_length=100)
        password_file: SecretName = ""
        folder: str = Field(default="/", max_length=300, pattern=r"^[A-Za-z0-9_./ -]+$")
        pattern: str = Field(default="*.log", max_length=100, pattern=r"^[A-Za-z0-9_.*?\[\] -]+$")
        use_tls: bool = True

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._ftp: ftplib.FTP | None = None

    def fetch(self, position: dict[str, Any]) -> Fetched:
        try:
            self._connect()
            return super().fetch(position)
        except (ftplib.Error, OSError, EOFError) as exc:
            raise InputError(f"FTP: {type(exc).__name__}: {_first_line(exc)}") from exc
        finally:
            self.close()

    def _connect(self) -> None:
        s = self.s
        ftp: ftplib.FTP
        if s.use_tls:
            ftp = ftplib.FTP_TLS(  # noqa: S321  # encrypted
                context=ssl.create_default_context(), timeout=20
            )
        else:
            ftp = ftplib.FTP(timeout=20)  # noqa: S321  # some devices offer nothing else
        ftp.connect(s.host, s.port)
        ftp.login(s.username, self.setup.secret(s.password_file))
        if isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.cwd(s.folder)
        self._ftp = ftp

    def _list(self) -> list[tuple[str, int]]:
        assert self._ftp is not None  # noqa: S101
        names = [
            n for n in self._ftp.nlst() if fnmatch.fnmatch(n.rsplit("/", 1)[-1], self.s.pattern)
        ]
        self._ftp.voidcmd("TYPE I")  # listing names switched to text
        return [(n, self._ftp.size(n) or 0) for n in sorted(names)[:1000]]

    def _read(self, name: str, offset: int, size: int) -> bytes:
        assert self._ftp is not None  # noqa: S101
        out = io.BytesIO()
        with self._ftp.transfercmd(f"RETR {name}", rest=offset or None) as connection:
            while out.tell() < size and (chunk := connection.recv(min(65_536, size - out.tell()))):
                out.write(chunk)
        try:
            self._ftp.voidresp()
        except ftplib.Error:
            logger.debug("ftp_transfer_cut")  # expected when only the start was read
        return out.getvalue()

    def close(self) -> None:
        if self._ftp:
            self._ftp.close()
            self._ftp = None


# --- VMware ------------------------------------------------------------------------------------


@register
class VmwareInput(Input):
    kind, title = "vmware", "VMware vCenter and ESXi events"

    class Settings(Common):
        host: Host
        port: int = Field(default=443, ge=1, le=65535)
        username: str = Field(max_length=200)
        password_file: SecretName
        verify_certificate: bool = True

    def fetch(self, position: dict[str, Any]) -> Fetched:
        from pyVim.connect import Disconnect, SmartConnect
        from pyVmomi import vim, vmodl

        s = self.s
        since = datetime.fromisoformat(position["since"]) if "since" in position else (
            datetime.now(UTC) - timedelta(hours=1))  # fmt: skip
        last = int(position.get("key", 0))
        try:
            service = SmartConnect(  # type: ignore[no-untyped-call]
                host=s.host, port=s.port, user=s.username,
                pwd=self.setup.secret(s.password_file),
                disableSslCertValidation=not s.verify_certificate,
            )  # fmt: skip
        except (vim.fault.InvalidLogin, vmodl.MethodFault, OSError, ssl.SSLError) as exc:
            raise InputError(f"VMware: {type(exc).__name__}") from exc
        try:
            period = vim.event.EventFilterSpec.ByTime(  # type: ignore[no-untyped-call]
                beginTime=since
            )
            collector = service.content.eventManager.CreateCollectorForEvents(
                vim.event.EventFilterSpec(time=period)  # type: ignore[no-untyped-call]
            )
            collector.RewindCollector()
            events: list[Any] = []
            while len(events) < s.batch and (page := collector.ReadNextEvents(100)):
                events += page
            collector.DestroyCollector()
        except vmodl.MethodFault as exc:
            raise InputError(f"VMware: {type(exc).__name__}") from exc
        finally:
            Disconnect(service)  # type: ignore[no-untyped-call]
        records: Records = []
        for event in sorted(events, key=lambda e: e.key):
            if event.key <= last:
                continue
            last, since = event.key, max(since, event.createdTime)
            records.append(_vmware_record(event))
        return Fetched(records, {"key": last, "since": since.isoformat()})


def _vmware_record(event: Any) -> dict[str, Any]:
    """The fields that the json parser of the pipeline knows."""
    name = type(event).__name__.rsplit(".", 1)[-1]
    failed = "BadUsername" in name or "Fail" in name or "Denied" in name
    record: dict[str, Any] = {
        "timestamp": event.createdTime.isoformat(), "product": "vSphere", "vendor": "VMware",
        "event_code": name, "message": event.fullFormattedMessage or name, "user": event.userName,
        "host": event.host.name if event.host else (event.vm.name if event.vm else ""),
        "severity": "medium" if failed else "informational",
        "outcome": "failure" if failed else "success", "action": "api_call", "category": "cloud",
    }  # fmt: skip
    if "Login" in name:
        record |= {"action": "logon", "category": "authentication",
                   "src_ip": getattr(event, "ipAddress", "")}  # fmt: skip
    if event.vm:
        record["virtual_machine"] = event.vm.name
    return record


# --- threat feeds and inventories ----------------------------------------------------------------


@register
class TaxiiInput(_Http):
    """A collection of a TAXII 2.1 server with STIX indicators."""

    kind, title = "taxii", "STIX/TAXII 2.1 collection"
    delivers = "indicators"

    class Settings(HttpSettings):
        collection: str = Field(pattern=r"^[A-Za-z0-9_-]{1,100}$")  # url is the API root
        score: int = Field(default=70, ge=1, le=100)  # when the indicator has no confidence
        valid_days: int = Field(default=90, ge=1, le=3650)
        interval_seconds: int = Field(default=3600, ge=60, le=86_400)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        params: dict[str, Any] = {"match[type]": "indicator", "limit": self.s.batch}
        if position.get("added_after"):
            params["added_after"] = position["added_after"]
        if position.get("next"):
            params["next"] = position["next"]
        reply = self._call(
            "GET", f"{self.s.url.rstrip('/')}/collections/{self.s.collection}/objects/",
            params=params, headers={"Accept": "application/taxii+json;version=2.1"},
        )  # fmt: skip
        try:
            envelope = reply.json()
        except ValueError as exc:
            raise InputError("The answer is not JSON.") from exc
        added = reply.headers.get("X-TAXII-Date-Added-Last") or position.get("added_after")
        more = bool(envelope.get("more") and envelope.get("next"))
        after = {"next": envelope["next"], "added_after": position.get("added_after"),
                 "newest": added} if more else {"added_after": added}  # fmt: skip
        return Fetched(list(envelope.get("objects") or []), after, more=more)


@register
class IndicatorListInput(_Http):
    """A text or CSV file with one indicator per line, as many free feeds offer it."""

    kind, title = "indicator_list", "Indicator list from a web address"
    delivers = "indicators"

    class Settings(HttpSettings):
        score: int = Field(default=60, ge=1, le=100)
        valid_days: int = Field(default=7, ge=1, le=3650)
        column: int = Field(default=1, ge=1, le=50)
        interval_seconds: int = Field(default=3600, ge=300, le=86_400)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        # An unchanged list is read again in time, or its indicators would reach their last day.
        recent = time.time() - float(position.get("read_at", 0)) < self.s.valid_days * 43_200
        headers = {"If-None-Match": position["etag"]} if position.get("etag") and recent else {}
        try:
            reply = self.setup.client.get(self.s.url, headers={**self._headers(), **headers})
        except httpx.HTTPError as exc:
            raise InputError(f"No answer: {type(exc).__name__}") from exc
        if reply.status_code == 304:
            return Fetched([], position)
        if reply.status_code >= 300:
            raise InputError(f"The server answered with HTTP {reply.status_code}.")
        records: Records = []
        for line in reply.text.splitlines()[:500_000]:
            line = line.strip()
            if not line or line[0] in "#;/":
                continue
            cells = [c.strip().strip('"') for c in re.split(r"[,;\t]", line)]
            if len(cells) >= self.s.column:
                records.append(cells[self.s.column - 1].split(" ")[0])
        return Fetched(records, {"etag": reply.headers.get("etag", ""), "read_at": time.time()})


@register
class CmdbInput(_Http):
    """An inventory that offers its assets as JSON, such as the table API of a CMDB."""

    kind, title = "cmdb", "Asset inventory (CMDB) with a JSON API"
    delivers = "assets"

    class Settings(HttpSettings):
        items: str = Field(default="", pattern=r"^[A-Za-z0-9_.]{0,100}$")
        # Our field: their field. name is required.
        mapping: dict[str, str] = Field(default={"name": "name"}, max_length=15)
        interval_seconds: int = Field(default=86_400, ge=300, le=604_800)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        data = self._json("GET", self.s.url)
        for part in filter(None, self.s.items.split(".")):
            data = data.get(part) if isinstance(data, dict) else None
        if not isinstance(data, list):
            raise InputError("The answer holds no list at this place.")
        records: Records = []
        for item in data:
            record = {}
            for ours, theirs in self.s.mapping.items():
                value: Any = item
                for part in theirs.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if value not in (None, ""):
                    record[ours] = value
            records.append(record)
        return Fetched(records, {})


# --- configuration -------------------------------------------------------------------------------


class InputData(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80,
                                           pattern=r"^[A-Za-z0-9_ .:/()-]+$")]  # fmt: skip
    kind: str = Field(max_length=40)
    settings: dict[str, Any]
    is_enabled: bool = True


class InputInfo(InputData):
    id: UUID
    status: str
    error: str
    events: int
    last_run: datetime | None
    updated_by: str
    updated_at: datetime


class InputService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    @staticmethod
    def catalog() -> list[dict[str, Any]]:
        return [
            {"kind": k, "title": c.title, "delivers": c.delivers,
             "version": c.version, "schema": c.Settings.model_json_schema()}
            for k, c in INPUTS.items()
        ]  # fmt: skip

    @staticmethod
    def checked(data: InputData) -> dict[str, Any]:
        cls = INPUTS.get(data.kind)
        if cls is None:
            raise BadRequestError(f"There is no input of the kind {data.kind}.")
        try:
            return cls.Settings.model_validate(data.settings).model_dump(mode="json")
        except ValidationError as exc:
            errors = exc.errors(include_url=False, include_input=False)
            first = errors[0]
            where = ".".join(str(p) for p in first["loc"])
            raise BadRequestError(f"{where}: {first['msg']}") from exc

    def all(self) -> list[InputInfo]:
        rows = self.pg.all(
            "SELECT id, name, kind, settings, is_enabled, status, error, events, last_run, "
            "updated_by, updated_at FROM inputs ORDER BY lower(name)"
        )
        return [InputInfo(**r) for r in rows]

    def save(self, data: InputData, actor: str, input_id: UUID | None = None) -> InputInfo:
        settings = self.checked(data)
        if input_id is None:
            row = self.pg.one(
                "INSERT INTO inputs (name, kind, settings, is_enabled, updated_by) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                [data.name, data.kind, Json(settings), data.is_enabled, actor],
            )
        else:
            current = next((i for i in self.all() if i.id == input_id), None)
            if current is None:
                raise NotFoundError("This input does not exist.")
            if current.kind != data.kind:
                raise ConflictError("The kind cannot change. Create a new input instead.")
            row = self.pg.one(
                "UPDATE inputs SET name = %s, settings = %s, is_enabled = %s, updated_by = %s, "
                "updated_at = now(), status = 'waiting', error = '' WHERE id = %s RETURNING id",
                [data.name, Json(settings), data.is_enabled, actor, input_id],
            )
        found = (row or {})["id"]
        return next(i for i in self.all() if i.id == found)

    def delete(self, input_id: UUID) -> str:
        row = self.pg.one("DELETE FROM inputs WHERE id = %s RETURNING name", [input_id])
        if row is None:
            raise NotFoundError("This input does not exist.")
        return str(row["name"])


# --- the service -----------------------------------------------------------------------------


class Runner:
    """Runs one input in a thread."""

    def __init__(
        self, row: dict[str, Any], pg: Postgres, runtime: PipelineRuntime, intel: IntelService,
        assets: AssetService, setup: Setup,
    ) -> None:  # fmt: skip
        self.id: UUID = row["id"]
        self.name: str = row["name"]
        self.version = row["updated_at"]
        self.pg = pg
        self.runtime = runtime
        self.intel = intel
        self.assets = assets
        cls = INPUTS[row["kind"]]
        self.settings = cls.Settings.model_validate(row["settings"])
        self.input = cls(self.settings, setup)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name=self.name, daemon=True)

    def step(self) -> bool:
        """One round. True when there is more to fetch at once."""
        row = self.pg.one("SELECT position FROM inputs WHERE id = %s", [self.id])
        position = (row or {}).get("position") or {}
        fetched = self.input.fetch(position)
        if fetched.records:
            self._store(fetched.records, position)
        self.pg.run(
            "UPDATE inputs SET position = %s, status = 'active', error = '', "
            "events = events + %s, last_run = now() WHERE id = %s",
            [Json(fetched.position), len(fetched.records), self.id],
        )
        if fetched.records:
            self.input.stored()
        return fetched.more

    def _store(self, records: Records, position: dict[str, Any]) -> None:
        delivers = self.input.delivers
        if delivers == "indicators":
            self.intel.store(self._indicators(records))
        elif delivers == "assets":
            text = json.dumps(records, default=str)
            report = self.assets.import_assets(text, self.name, f"input {self.name}")
            if report.errors:
                raise InputError(f"{len(report.errors)} records are wrong. {report.errors[0]}")
        else:
            self.runtime.refresh()
            source = Source(self.name, self.settings.parser, self.settings.timezone,
                            self.settings.retention_days)  # fmt: skip
            now = datetime.now(UTC)
            items = [Incoming(r, now, source=source) for part in records for r in expand(part)]
            # The same position gives the same id, so a repeated round changes nothing.
            token = f"{self.id}:{json.dumps(position, sort_keys=True)}:{content_token(records)}"
            self.runtime.store(items, uuid5(NAMESPACE, token))

    def _indicators(self, records: Records) -> list[IndicatorRecord]:
        settings: Any = self.settings
        until = datetime.now(UTC) + timedelta(days=settings.valid_days)
        found = []
        for record in records:
            if isinstance(record, str):
                if value := classify_value(record):
                    found.append(IndicatorRecord(
                        type=value[0], value=value[1], source=self.name, score=settings.score,
                        valid_until=until))  # fmt: skip
                continue
            if record.get("type") != "indicator" or record.get("pattern_type", "stix") != "stix":
                continue
            expires = _stix_time(record.get("valid_until")) or until
            for kind, text in values_in_pattern(str(record.get("pattern") or "")):
                found.append(IndicatorRecord(
                    type=kind, value=text, source=self.name,
                    score=int(record.get("confidence") or settings.score),
                    description=str(record.get("description") or record.get("name") or "")[:500],
                    labels=[str(x) for x in (record.get("indicator_types") or [])][:20],
                    external_id=str(record.get("id") or ""), valid_until=expires,
                    is_deleted=bool(record.get("revoked")),
                ))  # fmt: skip
        return found

    def _run(self) -> None:
        failures = 0
        while not self.stop.is_set():
            wait: float = self.settings.interval_seconds
            try:
                if self.step():
                    wait = 0
                failures = 0
            except Exception as exc:
                failures += 1
                wait = min(300, 5 * 2**failures)
                known = isinstance(exc, InputError | AppError)
                text = str(exc) if known else f"Unexpected problem: {type(exc).__name__}"
                logger.log(logging.WARNING if known else logging.ERROR, "input_failed",
                           extra={"input": self.name, "error": text},
                           exc_info=not known)  # fmt: skip
                self._note(text)
            self.stop.wait(wait)
        self.input.close()

    def _note(self, error: str) -> None:
        try:
            self.pg.run("UPDATE inputs SET status = 'failed', error = %s, last_run = now() "
                        "WHERE id = %s", [error[:500], self.id])  # fmt: skip
        except AppError:
            logger.warning("input_state_not_saved", extra={"input": self.name})


def _stix_time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


class InputRunners:
    def __init__(self, settings: InputSettings) -> None:
        self.settings = settings
        self.control = Database(settings)
        self.pool = open_pool(settings, size=20)
        self.tenants = TenantService(self.control)
        self.client = httpx.Client(timeout=30, follow_redirects=False)
        self.runners: dict[UUID, Runner] = {}
        self._databases: dict[str, Database] = {}
        self.stop = threading.Event()

    def refresh(self) -> None:
        wanted: dict[UUID, tuple[str, dict[str, Any]]] = {}
        for tenant in self.tenants.active():
            pg = Postgres(self.pool, tenant.slug)
            for row in pg.all("SELECT * FROM inputs WHERE is_enabled"):
                wanted[row["id"]] = (tenant.slug, row)
        for key, runner in list(self.runners.items()):
            if key not in wanted or wanted[key][1]["updated_at"] != runner.version:
                runner.stop.set()
                del self.runners[key]
        for key, (slug, row) in wanted.items():
            if key not in self.runners and row["kind"] in INPUTS:
                self._start(key, slug, row)

    def _start(self, key: UUID, slug: str, row: dict[str, Any]) -> None:
        own = scoped(self.settings, slug)
        db = self._databases.setdefault(slug, Database(own))
        pg = Postgres(self.pool, slug)
        setup = Setup(self.settings.secrets_dir, self.settings.import_dir, slug, self.client)
        try:
            runner = Runner(
                row, pg, PipelineRuntime(db, "inputs", retention_days=own.siem_retention_days),
                IntelService(db, own), AssetService(pg, db), setup,
            )  # fmt: skip
        except ValidationError as exc:
            logger.error("input_invalid",
                         extra={"input": row["name"], "errors": exc.error_count()})  # fmt: skip
            return
        self.runners[key] = runner
        runner.thread.start()

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                self.refresh()
                stats = {"inputs": len(self.runners)}
                self.control.insert(
                    f"{self.control.app}.service_heartbeats",
                    [["inputs", "inputs-1", datetime.now(UTC), json.dumps(stats)]],
                    ["service", "instance", "ts", "stats"],
                )
                HEALTH_FILE.touch()
            except AppError as exc:
                logger.error("refresh_failed", extra={"code": exc.code})
            except Exception:
                logger.exception("refresh_failed")
            self.stop.wait(15)
        for runner in self.runners.values():
            runner.stop.set()
        for runner in self.runners.values():
            runner.thread.join(10)
        self.pool.close()


def main(argv: list[str]) -> int:
    if "--check" in argv:
        fresh = HEALTH_FILE.exists() and time.time() - HEALTH_FILE.stat().st_mtime < 90
        return 0 if fresh else 1
    settings = InputSettings()
    configure_logging(settings.log_level)
    runners = InputRunners(settings)
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: runners.stop.set())
    logger.info("started", extra={"kinds": len(INPUTS)})
    runners.run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
