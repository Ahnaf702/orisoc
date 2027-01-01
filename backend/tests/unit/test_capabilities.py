"""The record of capabilities says nothing that the repository does not show."""

from typing import Any

import pytest

from app import __version__
from tools import capabilities as tool


@pytest.fixture(scope="module")
def register() -> tool.Register:
    return tool.load()


def changed(register: tool.Register, number: str, **values: Any) -> list[str]:
    copy = register.model_copy(deep=True)
    index = next(i for i, c in enumerate(copy.capabilities) if c.id == number)
    copy.capabilities[index] = copy.capabilities[index].model_copy(update=values)
    return tool.problems(copy)


def test_the_record_has_no_problem(register: tool.Register) -> None:
    assert tool.problems(register) == []
    assert register.version == __version__


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"id": "13.01"}, "used 2 times"),
        ({"name": "Notebooks"}, "two entries have this name"),
        ({"verification": "none"}, "nothing checked it"),
        ({"missing": "The half of it"}, "something is missing"),
        ({"what": ""}, "what it does"),
        ({"verification": "live"}, "live needs a date"),
        ({"implementation": "not_built", "missing": "All"}, "does not exist, so it was not checked"),
        ({"implementation": "partial"}, "does not say what is missing"),
        ({"sources": ["backend/app/siem/nothing.py"]}, "nothing.py does not exist"),
        ({"tests": ["backend/tests/unit/test_core.py::test_of_dreams"]}, "test_of_dreams"),
        ({"permissions": ["everything"]}, "no right everything"),
        ({"settings": ["NO_SUCH_SETTING"]}, "not in .env.example"),
        ({"needs": ["99.99"]}, "which does not exist"),
    ],
)  # fmt: skip
def test_what_is_found(register: tool.Register, values: dict[str, Any], message: str) -> None:
    assert any(message in p for p in changed(register, "13.02", **values)), message


def test_a_requirement_needs_an_entry(register: tool.Register) -> None:
    copy = register.model_copy(deep=True)
    copy.requirements[0].capabilities = []
    copy.requirements[1].capabilities = ["77.01"]
    found = tool.problems(copy)
    assert any("no entry belongs to it" in p for p in found)
    assert any("there is no entry 77.01" in p for p in found)
    copy.capabilities = [c for c in copy.capabilities if c.id != "05.07"]
    assert "05.07: the entry of version 0.5.0 is gone" in tool.problems(copy)


def test_no_document_promises_more() -> None:
    for path in (*(tool.REPO_ROOT / "docs").glob("*.md"), tool.REPO_ROOT / "README.md"):
        assert tool.unsupported(path.name, path.read_text("utf-8")) == []
    assert tool.unsupported("x", "OriSOC is production-ready.")
    assert tool.unsupported("x", "The platform is fully SOC 2 compliant.")
    assert not tool.unsupported("x", "Nobody says that it is certified: OriSOC is not certified.")
