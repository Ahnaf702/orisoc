"""XML log records as the same dictionaries that JSON gives, so every parser can read them.

Strangers can send XML, so a document type is refused: entities could otherwise grow to
gigabytes or read files. Size, depth and the number of elements have limits.
"""

import re
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from typing import Any, cast

MAX_CHARACTERS = 512_000
MAX_ELEMENTS = 2_000
MAX_DEPTH = 20
_START = re.compile(r"\s*<(?:\?xml\b|[A-Za-z])")
_DOCTYPE = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_WINDOWS_EVENT = re.compile(r"<Event[\s>]")


def looks_like_xml(text: str) -> bool:
    return bool(_START.match(text)) and text.rstrip().endswith(">")


def load_xml(text: str) -> dict[str, Any] | None:
    """One record, or None when the text is not usable XML."""
    if not looks_like_xml(text) or len(text) > MAX_CHARACTERS or _DOCTYPE.search(text):
        return None
    parser: ElementTree.XMLPullParser[Any] = ElementTree.XMLPullParser(["start", "end"])
    try:
        parser.feed(text)
        depth = elements = 0
        root: ElementTree.Element | None = None
        events = cast("Iterator[tuple[str, ElementTree.Element]]", parser.read_events())
        for kind, element in events:
            root = element if root is None else root
            depth += 1 if kind == "start" else -1
            elements += kind == "start"
            if depth > MAX_DEPTH or elements > MAX_ELEMENTS:
                return None
        parser.close()
    except (ElementTree.ParseError, ValueError):
        return None
    if root is None:
        return None
    if _name(root.tag) == "Event" and (system := _child(root, "System")) is not None:
        return _windows_event(root, system)
    value = _value(root)
    return value if isinstance(value, dict) else {_name(root.tag): value}


def split_xml(text: str) -> list[str]:
    """The Windows events in a body, each with its original text. Anything else is one record."""
    starts = [m.start() for m in _WINDOWS_EVENT.finditer(text)]
    if not starts:
        return [text]
    records = []
    for start, following in zip(starts, [*starts[1:], len(text)], strict=True):
        end = text.rfind("</Event>", start, following)
        if end != -1:
            records.append(text[start : end + len("</Event>")])
    return records or [text]


def _name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    return next((c for c in element if _name(c.tag) == name), None)


def _windows_event(root: ElementTree.Element, system: ElementTree.Element) -> dict[str, Any]:
    """Event Viewer and Windows Event Collection write this shape."""
    record: dict[str, Any] = {}
    for item in system:
        name, text = _name(item.tag), (item.text or "").strip()
        if name == "Provider":
            record["ProviderName"] = item.get("Name", "")
        elif name == "TimeCreated":
            record["TimeCreated"] = item.get("SystemTime", "")
        elif name in ("EventID", "Channel", "Computer", "Level", "EventRecordID"):
            record[name] = text
    data: dict[str, Any] = {}
    unnamed: list[str] = []
    for part in root:
        if _name(part.tag) == "EventData":
            for item in part:
                text = (item.text or "").strip()
                if named := item.get("Name"):
                    data[named] = text
                else:
                    unnamed.append(text)
        elif _name(part.tag) == "UserData":
            for item in part:
                inner = _value(item)
                data.update(inner if isinstance(inner, dict) else {})
        elif _name(part.tag) == "RenderingInfo":
            message = _child(part, "Message")
            record["Message"] = (message.text or "").strip() if message is not None else ""
    if unnamed and not data:
        record["StringInserts"] = unnamed
    else:
        record["EventData"] = data
    return record


def _value(element: ElementTree.Element) -> Any:
    """Attributes and child elements become keys. Repeated elements become a list."""
    result: dict[str, Any] = dict(element.attrib)
    for child in element:
        name, value = _name(child.tag), _value(child)
        if name in result:
            known = result[name]
            result[name] = [*known, value] if isinstance(known, list) else [known, value]
        else:
            result[name] = value
    text = (element.text or "").strip()
    if not result:
        return text
    if text:
        result["text"] = text
    return result
