"""The collection of one answer: what tools find, and the tools' own names and permissions."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel

from app.ai.soc.model import Evidence, Statement, StatementKind, Subject

MAX_EVIDENCE = 40


@dataclass
class Run:
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    evidence: list[Evidence] = field(default_factory=list)
    statements: list[Statement] = field(default_factory=list)
    headlines: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    subject: Subject = field(default_factory=Subject)
    calls: list[Any] = field(default_factory=list)
    permissions: frozenset[str] = frozenset()  # of the person who asks
    names: dict[str, list[str]] = field(default_factory=dict)  # kind: values, for "these users"

    def add(self, evidence: Evidence) -> str:
        """Returns the reference. The same evidence is kept once."""
        for known in self.evidence:
            if known.kind != evidence.kind:
                continue
            search = (evidence.query, evidence.start, evidence.end)
            same_search = evidence.kind == "events" and search[0] and search == (
                known.query, known.start, known.end)  # fmt: skip
            page = (evidence.link, evidence.title)
            if same_search or (page[0] and page == (known.link, known.title)):
                return known.ref
        if len(self.evidence) >= MAX_EVIDENCE:
            return ""
        evidence.ref = f"e{len(self.evidence) + 1}"
        self.evidence.append(evidence)
        for event in evidence.events:
            for name, kind in (
                ("user", "user"),
                ("target_user", "user"),
                ("host", "host"),
                ("src_ip", "ip"),
                ("dst_ip", "ip"),
                ("domain", "domain"),
            ):
                self.know(kind, str(event.fields.get(name) or ""))
        return evidence.ref

    def know(self, kind: str, *values: str) -> None:
        known = self.names.setdefault(kind, [])
        known += [v for v in dict.fromkeys(values) if v and v not in known and len(known) < 200]

    def say(self, kind: StatementKind, text: str, *refs: str) -> None:
        if text and not any(s.kind == kind and s.text == text for s in self.statements):
            self.statements.append(
                Statement(kind=kind, text=text, refs=[r for r in dict.fromkeys(refs) if r])
            )

    def fact(self, text: str, *refs: str) -> None:
        self.say("fact", text, *refs)

    def hypothesis(self, text: str, *refs: str) -> None:
        self.say("hypothesis", text, *refs)

    def advise(self, text: str, *refs: str) -> None:
        self.say("advice", text, *refs)

    def limit(self, text: str) -> None:
        self.say("limit", text)

    def headline(self, text: str) -> None:
        if text not in self.headlines:
            self.headlines.append(text)

    def suggest(self, *questions: str) -> None:
        self.suggestions += [q for q in questions if q not in self.suggestions]


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    permissions: tuple[str, ...]
    arguments: type[BaseModel]
    work: Callable[[Any, Run, Any], None]


TOOLS: dict[str, Tool] = {}


def tool(
    title: str, description: str, *permissions: str
) -> Callable[[Callable[[Any, Run, Any], None]], Callable[[Any, Run, Any], None]]:
    """Registers a method. Its second parameter is the model of its arguments."""

    def register(work: Callable[[Any, Run, Any], None]) -> Callable[[Any, Run, Any], None]:
        arguments = work.__annotations__["a"]
        TOOLS[work.__name__] = Tool(work.__name__, title, description, permissions, arguments, work)
        return work

    return register


def describe(tools: list[Tool]) -> list[dict[str, Any]]:
    """The tools as a language model gets them: names, purposes and arguments."""
    found = []
    for item in tools:
        schema = item.arguments.model_json_schema()
        needed = set(schema.get("required", ()))
        arguments = {
            name: " ".join(filter(None, [
                _type(spec), spec.get("description", ""), "(required)" if name in needed else "",
            ]))
            for name, spec in schema.get("properties", {}).items() if name != "label"
        }  # fmt: skip
        found.append({"tool": item.name, "use": item.description, "args": arguments})
    return found


def _type(spec: dict[str, Any]) -> str:
    if "enum" in spec:
        return "one of " + ", ".join(repr(v) if v == "" else str(v) for v in spec["enum"])
    if "anyOf" in spec:
        return " or ".join(_type(s) for s in spec["anyOf"] if s.get("type") != "null")
    return str(spec.get("type", "text")).replace("string", "text").replace("array", "list")
