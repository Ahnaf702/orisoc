"""What every input shares: the class, its settings, and what it may use."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

FILE_NAME = r"^[A-Za-z0-9][\w.-]{0,99}$"
SecretName = Annotated[str, StringConstraints(pattern=rf"{FILE_NAME}|^$")]
Host = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9.:_-]{1,253}$")]
Url = Annotated[str, StringConstraints(pattern=r"^https?://[!-~]+$", max_length=2000)]
Records = list[str | dict[str, Any]]


ErrorKind = Literal["auth", "network", "api", "data", "config", "other"]


class InputError(Exception):
    """The message is written for the administrator and holds no secrets."""

    def __init__(self, message: str, kind: ErrorKind = "other", retry_after: float = 0) -> None:
        super().__init__(message)
        self.kind = kind
        self.retry_after = retry_after  # the source asked to wait this long


@dataclass
class Fetched:
    records: Records = field(default_factory=list)
    position: dict[str, Any] = field(default_factory=dict)
    more: bool = False  # there is more right now, so do not wait
    refused: int = 0  # records that were left out, because required fields are missing
    why: str = ""  # they were left out, when it is something else


class Common(BaseModel):
    model_config = ConfigDict(extra="forbid")
    parser: str = Field(default="auto", max_length=60)
    timezone: str = Field(default="UTC", max_length=60)
    retention_days: int = Field(default=90, ge=1, le=3650)
    interval_seconds: int = Field(default=60, ge=5, le=86_400)
    batch: int = Field(default=1000, ge=1, le=10_000)


@dataclass
class Setup:
    """What an input may use."""

    secrets: Path
    folder: Path
    tenant: str
    client: httpx.Client
    stored_secret: Callable[[str], str | None] = lambda _: None  # credentials from the console

    def secret(self, name: str) -> str:
        """A credential from the console, or a file on the server. Tenants have a folder of their
        own, so that they cannot name the files of others."""
        if not name:
            return ""
        if (value := self.stored_secret(name)) is not None:
            return value.strip()
        path = self.secrets / self.tenant / name
        if not re.match(FILE_NAME, name) or not path.is_file():
            raise InputError(
                f"There is no credential named {name}, and no such file in secrets/{self.tenant}.",
                "config",
            )
        return path.read_text().strip()


class Input:
    kind: ClassVar[str]
    title: ClassVar[str]
    delivers: ClassVar[Literal["logs", "indicators", "assets"]] = "logs"
    Settings: ClassVar[type[Common]] = Common
    #: Raise it when stored settings or positions of an older version need a change.
    version: ClassVar[int] = 1

    def __init__(self, settings: Any, setup: Setup) -> None:
        self.s = settings
        self.setup = setup

    def fetch(self, position: dict[str, Any]) -> Fetched:
        raise NotImplementedError

    def test(self) -> Fetched:
        """For the connection test: a few records, without changing anything at the source."""
        return self.fetch({})

    def stored(self) -> None:
        """Called after the records are safe, for queues that want to know."""

    def close(self) -> None:
        """Called when the input is changed or turned off."""


INPUTS: dict[str, type[Input]] = {}


def register[T: type[Input]](cls: T) -> T:
    INPUTS[cls.kind] = cls
    return cls


def plain(value: Any) -> Any:
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).decode("utf-8", errors="replace")
    return value


def first_line(exc: Exception) -> str:
    return str(exc).strip().split("\n", 1)[0][:200]
