"""Patterns for log text, which strangers can write.

Python's engine is quick on ordinary lines, but some long lines can keep it busy for seconds. Long
text therefore goes to RE2, whose time only grows with the length of the text.
"""

import re
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

import re2

SHORT = 600  # characters


class Pattern:
    """The part of `re.Pattern` that parsers need. Flags are written in the pattern, as (?s)."""

    def __init__(self, source: str) -> None:
        self.source = source
        self._short = re.compile(source, re.ASCII)  # RE2 knows \w, \d and \s for ASCII only
        self._long = re2.compile(source)

    def _engine(self, text: str) -> Any:
        return self._short if len(text) <= SHORT else self._long

    def match(self, text: str) -> re.Match[str] | None:
        return self._engine(text).match(text)  # type: ignore[no-any-return]

    def search(self, text: str) -> re.Match[str] | None:
        return self._engine(text).search(text)  # type: ignore[no-any-return]

    def findall(self, text: str) -> list[Any]:
        return self._engine(text).findall(text)  # type: ignore[no-any-return]

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        return self._engine(text).finditer(text)  # type: ignore[no-any-return]

    def sub(self, replacement: str, text: str) -> str:
        return self._engine(text).sub(replacement, text)  # type: ignore[no-any-return]


compile = lru_cache(maxsize=None)(Pattern)


def match(source: str, text: str) -> re.Match[str] | None:
    return compile(source).match(text)


def search(source: str, text: str) -> re.Match[str] | None:
    return compile(source).search(text)


def sub(source: str, replacement: str, text: str) -> str:
    return compile(source).sub(replacement, text)
