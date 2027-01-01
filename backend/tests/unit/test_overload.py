"""What the collector does when more arrives than it can store, and what waits on its disk."""

import gzip
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from app.core.config import CollectorSettings
from app.core.errors import DatabaseUnavailableError
from app.siem import collector as module
from app.siem.protect import Protector

KEY = SecretStr("token-key-token-key-token-key-1234")


@pytest.fixture
def collector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> module.Collector:
    runtime = SimpleNamespace(pipeline=SimpleNamespace(protector=Protector(KEY, "a")))
    tenants = SimpleNamespace(runtimes={"default": runtime}, limits={}, tenant_of=lambda _: "default",
                              is_known=lambda _: True)  # fmt: skip
    monkeypatch.setattr(module, "TenantRuntimes", lambda *_: tenants)
    settings = CollectorSettings(
        collector_max_buffer=1000, collector_batch_rows=100, spool_dir=tmp_path, spool_max_bytes=100_000,
        collector_priority_senders="10.20.1.0/24, 10.0.0.5", clickhouse_ingest_password=SecretStr("x"),
    )  # fmt: skip
    return module.Collector(settings, db=SimpleNamespace(app="app", settings=settings))  # type: ignore[arg-type]


def test_important_senders_keep_their_room(collector: module.Collector) -> None:
    for number in range(1500):
        collector.receive(f"ordinary {number}", "192.0.2.1")
    assert len(collector.buffer) == 900
    for number in range(150):
        collector.receive(f"payment {number}", "10.20.1.7")
    assert len(collector.first) == 100
    assert collector.stats["dropped"] == 650
    assert dict(collector.left_out) == {"192.0.2.1": 600, "10.20.1.7": 50}, (
        "every loss has a sender"
    )
    assert collector.goes_first("10.0.0.5")
    assert not collector.goes_first("10.0.0.6")
    assert not collector.goes_first("not an address")


def test_nothing_forbidden_waits_on_the_disk(
    collector: module.Collector, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(*_: Any) -> None:
        raise DatabaseUnavailableError("gone")

    monkeypatch.setattr(collector, "store", unreachable)
    line = json.dumps({"bank_event": "payment.created", "pin": "9381", "card": "4111111111111111",
                       "transaction": "FT-77"})  # fmt: skip
    collector.receive(line, "10.20.1.7")
    collector._store_or_spool(collector.first)
    file = collector.spool.files()[0]
    text = gzip.decompress(file.read_bytes()).decode()
    for secret in ("9381", "4111111111111111", "FT-77"):
        assert secret not in text
    _, items = collector.spool.read(file)
    # After the outage it is cleaned once more, and the tokens stay the same.
    assert Protector(KEY, "a").clean(items[0].payload) == items[0].payload
