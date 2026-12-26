"""A small part of JSONPath: $.data.items[*].id, data.items, items[0], ['odd name'].

Paths come from administrators. There are no filters or expressions, so a path cannot run code."""

import re
from typing import Any

_PART = re.compile(
    r"\.?([A-Za-z0-9_@$ :/-]+|\*)|\[(\d{1,6}|\*)\]|\[(?:'([^']{1,200})'|\"([^\"]{1,200})\")\]"
)
PATTERN = r"^[^\x00-\x1f]{0,300}$"


def parse(path: str) -> list[str | int]:
    """The steps of a path. Raises ValueError with a message for the administrator."""
    text = path.strip()
    if text.startswith("$"):
        text = text[1:]
    steps: list[str | int] = []
    position = 0
    while position < len(text):
        match = _PART.match(text, position)
        if not match:
            raise ValueError(f"the path {path!r} cannot be read at position {position + 1}")
        name, index, single, double = match.groups()
        if index is not None:
            steps.append("*" if index == "*" else int(index))
        else:
            steps.append(name or single or double or "")
        position = match.end()
    return steps


def find(data: Any, path: str) -> list[Any]:
    """Every value at this place."""
    found = [data]
    for step in parse(path):
        following: list[Any] = []
        for value in found:
            if step == "*":
                if isinstance(value, list):
                    following += value
                elif isinstance(value, dict):
                    following += value.values()
            elif isinstance(value, dict):
                if str(step) in value:
                    following.append(value[str(step)])
            elif isinstance(value, list) and str(step).isdigit() and int(step) < len(value):
                following.append(value[int(step)])
        found = following
    return found


def first(data: Any, path: str) -> Any:
    """The first value that is not null, or None."""
    if isinstance(data, dict) and path in data:
        return data[path]  # names with dots, such as "source.ip"
    return next((v for v in find(data, path) if v is not None), None)
