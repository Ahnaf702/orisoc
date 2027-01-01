"""Text from the assistant cannot start a response action: the code that writes it does not even
know the module that carries actions out."""

import ast
import re
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"


def modules() -> dict[str, Path]:
    return {
        ".".join(("app", *path.relative_to(APP).with_suffix("").parts)).removesuffix(
            ".__init__"
        ): path
        for path in APP.rglob("*.py")
    }


def imports(path: Path, known: set[str]) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            found |= {node.module, *(f"{node.module}.{alias.name}" for alias in node.names)}
    return found & known


def reachable(start: set[str]) -> set[str]:
    paths = modules()
    seen: set[str] = set()
    left = set(start)
    while left:
        name = left.pop()
        seen.add(name)
        left |= imports(paths[name], set(paths)) - seen
    return seen


def test_the_assistant_does_not_know_the_response_module() -> None:
    writers = {name for name in modules() if name.startswith("app.ai")}
    writers |= {"app.siem.investigation", "app.siem.summary", "app.siem.behavior"}
    assert "app.siem.response" not in reachable(writers)


def test_only_the_api_for_people_can_request_an_action() -> None:
    paths = modules()
    users = {n for n, p in paths.items() if "app.siem.response" in imports(p, set(paths))}
    # Playbooks are written by one person and put into use by another. Live actions still wait.
    # Controls and reports check the chain of the actions. They ask for nothing.
    readers = {"app.compliance.measure", "app.compliance.setup", "app.reporting.setup"}
    assert users - readers == {
        "app.api.deps", "app.api.response", "app.siem.playbooks", "app.siem.detector"}  # fmt: skip
    for name, path in paths.items():
        if name.startswith(("app.compliance", "app.reporting")):
            calls = re.findall(r"\bresponse\.(\w+)\(", path.read_text(encoding="utf-8"))
            assert set(calls) <= {"verify"}, name


def test_only_the_gateway_opens_a_language_model() -> None:
    """Policy, redaction, limits and the log are in the gateway, so nothing may go around it."""
    users = {
        name
        for name, path in modules().items()
        if re.search(r"\b(?:open_provider|OpenAICompatibleProvider|AnthropicProvider)\b",
                     path.read_text(encoding="utf-8"))
    }  # fmt: skip
    assert users == {"app.ai.providers", "app.ai.gateway"}
