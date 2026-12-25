"""Inputs that need a server of another product.

Start them with `docker compose -f docker-compose.test.yml --profile inputs up -d`, and set
TEST_INPUT_SERVERS=1. Without it these tests are skipped.
"""

import asyncio
import json
import os
import time
from typing import Any
from uuid import uuid4

import pytest

from app.api.deps import Services
from tests.integration.conftest import count

pytestmark = pytest.mark.skipif(
    not os.environ.get("TEST_INPUT_SERVERS"), reason="TEST_INPUT_SERVERS is not set"
)
LINE = "<38>1 2026-12-25T08:00:0{}Z web1 sshd 1 - - Failed password for bob from 203.0.113.7 port 1 ssh2"


def rounds(runner: Any, number: int = 4) -> None:
    for _ in range(number):
        runner.step()


def test_nats(services: Services, make: Any) -> None:
    stream = f"logs-{uuid4().hex[:8]}"

    async def publish(numbers: range) -> None:
        import nats

        client = await nats.connect("nats://127.0.0.1:14222")
        js = client.jetstream()
        await js.add_stream(name=stream, subjects=[f"{stream}.*"])
        for i in numbers:
            await js.publish(f"{stream}.ssh", LINE.format(i).encode())
        await client.close()

    asyncio.run(publish(range(3)))
    settings = {"servers": ["nats://127.0.0.1:14222"], "stream": stream, "subject": f"{stream}.*"}
    runner = make("nats", **settings)
    runner.step()
    assert count(services, runner.name) == 3
    # The service stops after storing the events and before it told the queue.
    runner.input.stored = lambda: None
    asyncio.run(publish(range(3, 5)))
    rounds(runner, 2)
    assert count(services, runner.name) == 5
    runner.input.close()


def test_kafka(services: Services, make: Any) -> None:
    from aiokafka import AIOKafkaProducer

    topic = f"logs-{uuid4().hex[:8]}"

    async def publish(numbers: range) -> None:
        producer = AIOKafkaProducer(bootstrap_servers="127.0.0.1:19092")
        await producer.start()
        for i in numbers:
            await producer.send_and_wait(topic, json.dumps({"event": i, "user": "bob"}).encode())
        await producer.stop()

    asyncio.run(publish(range(3)))
    runner = make("kafka", brokers=["127.0.0.1:19092"], topic=topic)
    deadline = time.monotonic() + 40
    while count(services, runner.name) < 3 and time.monotonic() < deadline:
        runner.step()
    assert count(services, runner.name) == 3
    runner.input.stored = lambda: None  # no commit
    asyncio.run(publish(range(3, 7)))
    rounds(runner)
    assert count(services, runner.name) == 7
    runner.input.close()


def test_vmware(services: Services, make: Any, tmp_path: Any) -> None:
    (tmp_path / "secrets" / "default" / "vc").write_text("pass")
    settings = {"host": "127.0.0.1", "port": 18989, "username": "user", "password_file": "vc",
                "verify_certificate": False}  # fmt: skip
    runner = make("vmware", **settings)
    runner.step()
    found = count(services, runner.name)
    assert found > 10, "the simulator writes events about its machines when it starts"
    runner.step()
    rows = services.db.query(
        f"SELECT count(), uniqExact(raw) FROM {services.db.analytics}.security_events "
        "WHERE source_name = {n:String}", {"n": runner.name},
    ).rows[0]  # fmt: skip
    assert rows[0] == rows[1], "the sessions of the input itself are new events, and none is double"
