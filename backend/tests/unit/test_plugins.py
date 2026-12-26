"""Python files with formats and connectors of your own."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app.siem import plugins
from app.siem.inputs import INPUTS
from app.siem.inputs.base import InputError, Setup
from app.siem.parsers.base import PLUGINS, REGISTRY
from app.siem.pipeline import Incoming, Pipeline, Source
from app.siem.schema import COLUMNS

PARSER = """
from app.siem.parsers.base import Parser, base, register


@register
class Door(Parser):
    name, title = "door_control", "Door control"
    vendor, product = "Acme", "Doors"
    sample = "DOOR 7 opened by alice"

    def matches(self, message, record, env):
        return record is None and message.startswith("DOOR ")

    def parse(self, message, record, env):
        event = base(env, self, message)
        event.update(user=message.rsplit(" ", 1)[-1], action="logon", category="authentication")
        return event
"""
INPUT = """
from app.siem.inputs import Fetched, Input, register


@register
class Clock(Input):
    kind, title = "clock", "A clock"

    def fetch(self, position):
        return Fetched(["tick"], {"n": position.get("n", 0) + 1})
"""


@pytest.fixture
def folder(tmp_path: Path) -> Iterator[Path]:
    (tmp_path / "door.py").write_text(PARSER)
    (tmp_path / "clock.py").write_text(INPUT)
    (tmp_path / "broken.py").write_text("import nothing_like_this\n")
    (tmp_path / "Not-Valid.py").write_text("raise SystemExit\n")
    yield tmp_path
    plugins._loaded.clear()
    PLUGINS.clear()
    REGISTRY.pop("door_control", None)
    INPUTS.pop("clock", None)


def test_plugins_are_loaded_and_asked_first(folder: Path) -> None:
    report = plugins.load_plugins(folder)
    assert (report["door"], report["clock"]) == ("", "")
    assert "ModuleNotFoundError" in report["broken"], "a broken file does not stop the service"
    assert set(report) == {"door", "clock", "broken"}
    assert "clock" in INPUTS
    line = "<30>Dec 25 10:15:00 gate1 DOOR 7 opened by alice"
    item = Incoming(line, datetime(2026, 12, 25, 12, tzinfo=UTC), "", Source("x"))
    row = dict(zip(COLUMNS, Pipeline("t").process([item], UUID(int=0)).rows[0], strict=True))
    assert (row["source_type"], row["user"], row["host"]) == ("door_control", "alice", "gate1")
    assert plugins.load_plugins(folder) == report, "once is enough"


def test_a_missing_folder_is_fine(tmp_path: Path) -> None:
    assert plugins.load_plugins(tmp_path / "none") == plugins._loaded


def test_the_examples_of_the_guide_work(tmp_path: Path) -> None:
    import re

    guide = (Path(__file__).resolve().parents[3] / "docs/NORMALIZER_GUIDE.md").read_text()
    parser, source = re.findall(r"```python\n(.*?)```", guide, re.S)
    (tmp_path / "acme_door.py").write_text(parser)
    (tmp_path / "acme_input.py").write_text(source)
    try:
        report = plugins.load_plugins(tmp_path)
        assert (report["acme_door"], report["acme_input"]) == ("", "")
        line = REGISTRY["acme_door"].sample
        item = Incoming(line, datetime(2026, 12, 25, 12, tzinfo=UTC), "", Source("x"))
        row = dict(zip(COLUMNS, Pipeline("t").process([item], UUID(int=0)).rows[0], strict=True))
        assert (row["user"], row["outcome"], row["host"]) == ("alice", "failure", "door-3")
        assert row["fields"]["badge"] == "1234"
        client = httpx.Client(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json=[{"id": 7}])
            if r.headers["x-key"] == "k" else httpx.Response(401)))  # fmt: skip
        cls = INPUTS["acme_doors"]
        for secret, works in (("k", True), ("wrong", False)):
            setup = Setup(tmp_path, tmp_path, "default", client, lambda _, s=secret: s)
            made = cls(cls.Settings(url="http://door.test", key_file="key"), setup)
            if works:
                assert made.fetch({}).position == {"last": 7}
            else:
                with pytest.raises(InputError, match="refused"):
                    made.fetch({})
    finally:
        plugins._loaded.clear()
        PLUGINS.clear()
        REGISTRY.pop("acme_door", None)
        INPUTS.pop("acme_doors", None)
