"""Message queues: Kafka and NATS JetStream."""

import asyncio
import logging
import ssl
import threading
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import Field, StringConstraints

from app.siem.inputs.base import (
    Common,
    Fetched,
    Host,
    Input,
    InputError,
    Records,
    SecretName,
    Setup,
    register,
)
from app.siem.pipeline import split_body

logger = logging.getLogger("inputs")


def _kind(exc: Exception) -> Literal["auth", "network"]:
    text = f"{type(exc).__name__} {exc}".lower()
    return "auth" if any(w in text for w in ("auth", "sasl", "permission")) else "network"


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
        group: str = Field(default="orisoc", pattern=r"^[A-Za-z0-9_.-]{1,200}$")
        security: Literal["plaintext", "ssl", "sasl_ssl"] = "plaintext"
        username: str = Field(default="", max_length=200)
        password_file: SecretName = ""
        interval_seconds: int = Field(default=5, ge=5, le=3600)

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._loop = _Loop()
        self._consumer: Any = None
        self._group = f"{settings.group}-{setup.tenant}"

    async def _connect(self) -> Any:
        from aiokafka import AIOKafkaConsumer

        s, more = self.s, dict[str, Any]()
        if s.security != "plaintext":
            more["ssl_context"] = ssl.create_default_context()
        if s.security == "sasl_ssl":
            more |= {"sasl_mechanism": "PLAIN", "sasl_plain_username": s.username,
                     "sasl_plain_password": self.setup.secret(s.password_file)}  # fmt: skip
        consumer = AIOKafkaConsumer(
            s.topic, bootstrap_servers=s.brokers, group_id=self._group,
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
            raise InputError(f"Kafka: {type(exc).__name__}", _kind(exc)) from exc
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

    def test(self) -> Fetched:
        self._group += f"-test-{uuid4().hex[:8]}"  # so the running input keeps its messages
        return self.fetch({})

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
        consumer: str = Field(default="orisoc", pattern=r"^[A-Za-z0-9_-]{1,200}$")
        username: str = Field(default="", max_length=200)
        password_file: SecretName = ""
        interval_seconds: int = Field(default=5, ge=5, le=3600)

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._loop = _Loop()
        self._client: Any = None
        self._subscription: Any = None
        self._waiting: list[Any] = []
        self._durable: str | None = f"{settings.consumer}-{setup.tenant}"

    def test(self) -> Fetched:
        self._durable = None  # a consumer of its own that disappears again
        return self.fetch({})

    async def _connect(self) -> None:
        import nats

        login = {"user": self.s.username, "password": self.setup.secret(self.s.password_file)}
        self._client = await nats.connect(
            self.s.servers, connect_timeout=5, max_reconnect_attempts=2,
            **(login if self.s.username else {}),
        )  # fmt: skip
        self._subscription = await self._client.jetstream().pull_subscribe(
            self.s.subject, durable=self._durable, stream=self.s.stream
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
            raise InputError(f"NATS: {type(exc).__name__}", _kind(exc)) from exc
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
