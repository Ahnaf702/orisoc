"""Syslog collector: UDP, TCP and TLS in, normalized events out.

Usage: python -m app.siem.collector          run the collector
       python -m app.siem.collector --check  exit with 0 when it is healthy

When ClickHouse is unreachable, batches go to a spool directory and are sent later, in order.
Each batch has a fixed id that ClickHouse uses to drop repeats, so a batch that was stored
before the connection broke is not stored twice.
"""

import asyncio
import contextlib
import gzip
import ipaddress
import json
import logging
import re
import signal
import socket
import ssl
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from app.core.clickhouse import Database
from app.core.config import CollectorSettings
from app.core.errors import AppError
from app.core.logging import configure_logging
from app.core.tenants import DEFAULT
from app.siem import snmp
from app.siem.flows import FlowDecoder, FlowError
from app.siem.pipeline import CHECK_LINE, Incoming
from app.siem.plugins import load_plugins
from app.siem.sources import TenantRuntimes

logger = logging.getLogger("collector")

HEALTH_FILE = Path("/tmp/collector.ok")  # noqa: S108  # private to the container
MAX_MESSAGE = 65_536
IDLE_SECONDS = 3600
HEARTBEAT_SECONDS = 15


class Framer:
    """Splits a TCP stream into messages: octet counting (RFC 6587) or one line each."""

    _COUNT = re.compile(rb"^(\d{1,6}) (?=<)")

    def __init__(self) -> None:
        self._data = b""

    def feed(self, chunk: bytes) -> list[str]:
        self._data += chunk
        messages: list[bytes] = []
        while self._data:
            if match := self._COUNT.match(self._data):
                end = match.end() + int(match[1])
                if int(match[1]) <= MAX_MESSAGE:
                    if len(self._data) < end:
                        break
                    messages.append(self._data[match.end() : end])
                    self._data = self._data[end:].lstrip(b"\r\n")
                    continue
            position = min(
                (p for p in (self._data.find(b"\n"), self._data.find(b"\x00")) if p >= 0),
                default=-1,
            )
            if position < 0:
                if len(self._data) > MAX_MESSAGE:
                    messages.append(self._data[:MAX_MESSAGE])
                    self._data = b""
                break
            messages.append(self._data[:position])
            self._data = self._data[position + 1 :]
        return [text for m in messages if (text := m.decode("utf-8", errors="replace").strip())]

    def rest(self) -> list[str]:
        text = self._data.decode("utf-8", errors="replace").strip()
        self._data = b""
        return [text] if text else []


class Spool:
    """Batches on disk, oldest first."""

    def __init__(self, directory: Path, max_bytes: int) -> None:
        self.directory = directory
        self.max_bytes = max_bytes
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        for unfinished in directory.glob("*.tmp"):
            unfinished.unlink()

    def files(self) -> list[Path]:
        return sorted(self.directory.glob("*.json.gz"))

    def size(self) -> int:
        return sum(f.stat().st_size for f in self.files())

    def write(self, batch_id: UUID, items: Sequence[Incoming]) -> bool:
        """False when the spool is full."""
        if self.size() >= self.max_bytes:
            return False
        body = {
            "batch_id": str(batch_id),
            "items": [[i.received_at.isoformat(), i.sender, i.payload] for i in items],
        }
        target = self.directory / f"{time.time_ns():020d}-{batch_id}.json.gz"
        partial = target.with_suffix(".tmp")
        partial.touch(mode=0o600)  # logs can hold personal data
        partial.write_bytes(gzip.compress(json.dumps(body).encode(), compresslevel=3))
        partial.rename(target)
        return True

    @staticmethod
    def read(path: Path) -> tuple[UUID, list[Incoming]]:
        body = json.loads(gzip.decompress(path.read_bytes()))
        return UUID(body["batch_id"]), [
            Incoming(payload, datetime.fromisoformat(stamp), sender)
            for stamp, sender, payload in body["items"]
        ]


class Collector:
    def __init__(self, settings: CollectorSettings, db: Database | None = None) -> None:
        self.settings = settings
        self.db = db or Database(settings)
        self.tenants = TenantRuntimes(self.db, settings, settings.collector_name)
        self.runtime = self.tenants.runtimes[DEFAULT]
        self.flows = FlowDecoder()
        self.spool = Spool(settings.spool_dir, settings.spool_max_bytes)
        self.buffer: list[Incoming] = []
        self.first: list[Incoming] = []  # events that go before the others
        self.priority = [ipaddress.ip_network(n.strip(), strict=False)
                         for n in settings.collector_priority_senders.split(",") if n.strip()]  # fmt: skip
        self._is_first: dict[str, bool] = {}
        self.left_out: Counter[str] = Counter()  # events by sender that there was no room for
        self.stats: Counter[str] = Counter()
        self.database_ok = False
        self._ready = asyncio.Event()  # a full batch is waiting
        self._room = asyncio.Event()  # connections may read on
        self._room.set()
        self._stop = asyncio.Event()
        self._connections = 0
        self.udp_port = self.tcp_port = self.tls_port = 0
        self.packet_ports: list[int] = []  # flows, sFlow, SNMP

    # --- receiving ---

    def goes_first(self, sender: str) -> bool:
        if not self.priority:
            return False
        known = self._is_first.get(sender)
        if known is None:
            try:
                address = ipaddress.ip_address(sender)
                known = any(address.version == n.version and address in n for n in self.priority)
            except ValueError:
                known = False
            if len(self._is_first) > 50_000:
                self._is_first.clear()
            self._is_first[sender] = known
        return known

    def _leave_out(self, sender: str, count: int = 1) -> None:
        """Every event that is lost is counted, with who sent it."""
        self.stats["dropped"] += count
        if sender in self.left_out or len(self.left_out) < 1000:
            self.left_out[sender] += count
        else:
            self.left_out["others"] += count

    def receive(self, message: str | dict[str, Any], sender: str) -> None:
        self.stats["received"] += 1
        if (not self.settings.collector_accept_unknown and not self.tenants.is_known(sender)
                and not (isinstance(message, str) and CHECK_LINE.fullmatch(message))):  # fmt: skip
            self.stats["refused"] += 1
            return
        limit = self.tenants.limits.get(self.tenants.tenant_of(sender))
        if limit and not limit.allow():
            self.stats["over_limit"] += 1
            return
        waiting, most = len(self.buffer) + len(self.first), self.settings.collector_max_buffer
        is_first = self.goes_first(sender)
        # With senders that go first, the last tenth of the room is for them.
        if waiting >= (most if is_first or not self.priority else most * 0.9):
            self._leave_out(sender)
            return
        (self.first if is_first else self.buffer).append(
            Incoming(message, datetime.now(UTC), sender)
        )
        if waiting + 1 >= self.settings.collector_batch_rows:
            self._ready.set()
        if waiting + 1 >= most * 0.8:
            self._room.clear()  # TCP senders wait; UDP has no way to be told

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sender = str((writer.get_extra_info("peername") or ("",))[0])
        if self._connections >= self.settings.collector_max_connections:
            self.stats["connections_refused"] += 1
            writer.close()
            return
        self._connections += 1
        framer = Framer()
        try:
            while not self._stop.is_set():
                if not self.goes_first(sender):
                    await self._room.wait()
                chunk = await asyncio.wait_for(reader.read(65_536), IDLE_SECONDS)
                if not chunk:
                    break
                for message in framer.feed(chunk):
                    self.receive(message, sender)
        except (TimeoutError, ConnectionError, ssl.SSLError):
            pass
        finally:
            for message in framer.rest():
                self.receive(message, sender)
            self._connections -= 1
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    # --- storing ---

    def store(self, batch_id: UUID, items: Sequence[Incoming]) -> None:
        with contextlib.suppress(AppError):
            self.tenants.refresh()
        for batch in self.tenants.store(items, batch_id):
            self.stats["stored"] += len(batch.rows)
            self.stats["parsed"] += batch.parsed
            self.stats["partial"] += batch.partial
            self.stats["unparsed"] += batch.failed
            self.stats["threats"] += batch.threats

    def _store_or_spool(self, items: Sequence[Incoming]) -> None:
        batch_id = uuid4()
        # While older batches wait, new ones queue behind them, so order is kept.
        if not self.spool.files():
            try:
                self.store(batch_id, items)
                self.database_ok = True
                return
            except AppError as exc:
                self.database_ok = False
                logger.warning("batch_spooled", extra={"events": len(items), "reason": exc.code})
        if not self.spool.write(batch_id, [self._cleaned(i) for i in items]):
            for sender, count in Counter(i.sender for i in items).items():
                self._leave_out(sender, count)
            logger.error("spool_full", extra={"events": len(items)})

    def _cleaned(self, item: Incoming) -> Incoming:
        """What must not be stored must not wait on the disk either."""
        runtime = self.tenants.runtimes.get(self.tenants.tenant_of(item.sender), self.runtime)
        return replace(item, payload=runtime.pipeline.protector.clean(item.payload))

    def _drain(self) -> None:
        for path in self.spool.files():
            try:
                batch_id, items = self.spool.read(path)
            except (ValueError, OSError, KeyError, EOFError) as exc:
                logger.error("spool_file_damaged", extra={"file": path.name, "error": repr(exc)})
                path.rename(path.with_suffix(".damaged"))
                continue
            try:
                self.store(batch_id, items)
            except AppError:
                self.database_ok = False
                return
            self.database_ok = True
            path.unlink()
            logger.info("spool_sent", extra={"events": len(items)})

    async def _flush_loop(self) -> None:
        while not (self._stop.is_set() and not self.buffer and not self.first):
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._ready.wait(), self.settings.collector_flush_seconds)
            self._ready.clear()
            while self.buffer or self.first:
                rows = self.settings.collector_batch_rows
                items, self.first = self.first[:rows], self.first[rows:]
                if len(items) < rows:
                    more = rows - len(items)
                    items, self.buffer = items + self.buffer[:more], self.buffer[more:]
                if len(self.buffer) + len(self.first) < self.settings.collector_max_buffer * 0.5:
                    self._room.set()
                await asyncio.to_thread(self._store_or_spool, items)
                if len(self.buffer) + len(self.first) < rows and not self._stop.is_set():
                    break

    async def _drain_loop(self) -> None:
        while not self._stop.is_set():
            if self.spool.files():
                await asyncio.to_thread(self._drain)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), 5)

    async def _heartbeat_loop(self) -> None:
        last, last_time = 0, time.monotonic()
        while not self._stop.is_set():
            now = time.monotonic()
            received = self.stats["received"]
            rate = (received - last) / max(now - last_time, 0.001)
            last, last_time = received, now
            HEALTH_FILE.touch()
            await asyncio.to_thread(self._heartbeat, rate)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), HEARTBEAT_SECONDS)

    def _heartbeat(self, rate: float) -> None:
        stats: dict[str, Any] = {
            **self.stats, "events_per_second": round(rate, 1), "buffered": len(self.buffer) + len(self.first),
            "left_out": dict(self.left_out.most_common(20)),
            "spooled_batches": len(self.spool.files()), "connections": self._connections,
            "sources": sum(r.pipeline.source_count for r in self.tenants.runtimes.values()),
            "indicators": len(self.runtime.pipeline.indicators),
            "tenants": len(self.tenants.runtimes),
            **self.flows.stats, **sum(
                (r.pipeline.router.stats for r in self.tenants.runtimes.values()), Counter()),
        }  # fmt: skip
        try:
            self.tenants.refresh()
            self.db.insert(
                f"{self.db.app}.service_heartbeats",
                [["collector", self.settings.collector_name, datetime.now(UTC), json.dumps(stats)]],
                ["service", "instance", "ts", "stats"],
                account="ingest",
            )
            self.database_ok = True
        except AppError:
            self.database_ok = False

    # --- running ---

    async def start(self) -> list[Any]:
        s = self.settings
        loop = asyncio.get_running_loop()
        collector = self

        class Udp(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple[str | Any, int]) -> None:
                if text := data.decode("utf-8", errors="replace").strip("\r\n\x00 "):
                    collector.receive(text, str(addr[0]))

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # A large kernel buffer absorbs bursts. The kernel caps it at net.core.rmem_max.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024 * 1024)
        sock.bind((s.syslog_host, s.syslog_port))
        transport, _ = await loop.create_datagram_endpoint(Udp, sock=sock)
        self.udp_port = sock.getsockname()[1]
        servers: list[Any] = [transport]
        for port, handler in (
            (s.flow_port, self._receive_flows), (s.sflow_port, self._receive_flows),
            (s.snmp_port, self._receive_trap),
        ):  # fmt: skip
            if port >= 0:
                servers.append(await self._udp(port, handler))
        tcp = await asyncio.start_server(self._serve, s.syslog_host, s.syslog_port or self.udp_port)
        self.tcp_port = tcp.sockets[0].getsockname()[1]
        servers.append(tcp)
        if s.syslog_tls_cert and s.syslog_tls_key:
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(s.syslog_tls_cert, s.syslog_tls_key)
            if s.syslog_tls_client_ca:
                context.load_verify_locations(s.syslog_tls_client_ca)
                context.verify_mode = ssl.CERT_REQUIRED
            tls = await asyncio.start_server(
                self._serve, s.syslog_host, s.syslog_tls_port, ssl=context
            )
            self.tls_port = tls.sockets[0].getsockname()[1]
            servers.append(tls)
        logger.info(
            "listening",
            extra={"udp": self.udp_port, "tcp": self.tcp_port, "tls": self.tls_port or "off"},
        )
        return servers

    async def _udp(self, port: int, handler: Callable[[bytes, str], None]) -> Any:
        class Packets(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple[str | Any, int]) -> None:
                handler(data, str(addr[0]))

        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            Packets, local_addr=(self.settings.syslog_host, port)
        )
        self.packet_ports.append(transport.get_extra_info("sockname")[1])
        return transport

    def _receive_flows(self, data: bytes, sender: str) -> None:
        try:
            for record in self.flows.decode(data, sender):
                self.receive(record, sender)
        except FlowError as exc:
            self._damaged("flow_packet_refused", exc, sender)

    def _receive_trap(self, data: bytes, sender: str) -> None:
        try:
            self.receive(snmp.decode(data), sender)
        except snmp.SnmpError as exc:
            self._damaged("snmp_packet_refused", exc, sender)

    def _damaged(self, event: str, exc: Exception, sender: str) -> None:
        self.stats["packets_refused"] += 1
        if self.stats["packets_refused"] % 1000 == 1:  # strangers must not fill the log
            logger.warning(event, extra={"sender": sender, "error": str(exc)})

    async def run(self) -> None:
        servers = await self.start()
        loops = [asyncio.create_task(f()) for f in
                 (self._flush_loop, self._drain_loop, self._heartbeat_loop)]  # fmt: skip
        await self._stop.wait()
        logger.info("stopping", extra={"buffered": len(self.buffer)})
        for server in servers:
            server.close()
        await asyncio.gather(*loops)  # stores or spools what is still in memory
        self.tenants.close()

    def stop(self) -> None:
        self._stop.set()
        self._ready.set()
        self._room.set()


async def _main(settings: CollectorSettings) -> None:
    collector = Collector(settings)
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(name, collector.stop)
    await collector.run()


def main(argv: list[str]) -> int:
    if "--check" in argv:
        fresh = HEALTH_FILE.exists() and time.time() - HEALTH_FILE.stat().st_mtime < 60
        return 0 if fresh else 1
    settings = CollectorSettings()
    configure_logging(settings.log_level)
    load_plugins(settings.plugins_dir)
    asyncio.run(_main(settings))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
