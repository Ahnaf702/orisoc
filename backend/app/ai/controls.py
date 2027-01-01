"""What decides whether a request may go to a language model, and what one may cost.

A model inside the organization is used as the policy says. A hosted one also needs an approval:
who allowed it, for which purposes and which kind of data, until when, and on what terms of the
provider. A change of the address, the model, its revision or the region ends the approval.
"""

import ipaddress
import math
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import BadRequestError, UpstreamError

# From the least to the most that a request tells about the organization.
Shared = Literal["question", "aggregates", "alerts", "events"]
LEVELS: tuple[Shared, ...] = ("question", "aggregates", "alerts", "events")
Failure = Literal[
    "", "policy", "approval", "purpose", "budget", "rate", "busy", "too_large", "timeout",
    "limited", "server", "refused", "unreachable", "malformed", "revision", "address", "paused",
]  # fmt: skip
Purpose = Literal["search", "summary", "investigation", "assistant", "workflow", "test"]
# The features of OriSOC, and the purpose that an approval names.
PURPOSES: dict[str, Purpose] = {
    "question to SQL": "search", "explain a result": "search", "alert summary": "summary", "report": "summary",
    "case analysis": "investigation", "assistant: choose tools": "assistant",
    "assistant: write the answer": "assistant", "info": "test", "connection test": "test",
}  # fmt: skip


def purpose_of(name: str) -> Purpose:
    return PURPOSES.get(name, "workflow" if name.startswith("workflow") else "assistant")


class Terms(BaseModel):
    """What the provider agreed to. OriSOC cannot check it: a person read the contract."""

    model_config = ConfigDict(extra="forbid")
    training: Literal["no", "yes", "unknown"] = "unknown"  # with our data
    retention_days: int | None = Field(default=None, ge=0, le=3650)
    region: str = Field(default="", max_length=80)
    reference: str = Field(default="", max_length=300)  # the contract or the assessment


class ApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_class: Shared = "question"
    purposes: list[Purpose] = Field(min_length=1, max_length=10)
    until: datetime
    terms: Terms


class BlockedError(UpstreamError):
    """OriSOC itself does not send this request to this model."""

    def __init__(self, category: Failure, message: str) -> None:
        super().__init__(message)
        self.category = category


def check_approval(
    p: Any, purpose: Purpose, shared: Shared, now: datetime | None = None
) -> str:  # fmt: skip
    """The reason why this is allowed, for the record. Raises when it is not."""
    if p.purposes and purpose not in (*p.purposes, "test"):
        raise BlockedError("purpose", f"{p.name} is not meant for this purpose ({purpose}).")
    if p.is_local:
        return "inside the organization"
    if purpose == "test" and shared == "question":
        return "connection test without data"
    now = now or datetime.now(UTC)
    if not p.approved_until or not p.approved_by:
        raise BlockedError("approval", f"Nobody approved the hosted model {p.name} yet.")
    if p.approved_until <= now:
        raise BlockedError("approval", f"The approval of {p.name} ended.")
    if LEVELS.index(shared) > LEVELS.index(p.data_class or "question"):
        raise BlockedError("approval", f"{p.name} is approved for less than {shared}.")
    return f"approved by {p.approved_by} until {p.approved_until:%Y-%m-%d}"


def check_address(base_url: str, *, is_local: bool) -> None:
    """A hosted model needs HTTPS. One that counts as local must not have a public address, because
    it gets data that no hosted model gets."""
    if not base_url:
        if is_local:
            raise BadRequestError("A model inside the organization needs its address.")
        return
    parts = urlsplit(base_url)
    if not is_local:
        if parts.scheme != "https":
            raise BadRequestError("A hosted model needs an address with https://.")
        return
    for address in _addresses(parts.hostname or ""):
        if address.is_global:
            raise BadRequestError(
                f"{parts.hostname} has a public address, so it is not inside the organization. "
                "Add it as a hosted model and approve it."
            )


def _addresses(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return []  # not known here. The request will fail too, or reach what this server knows.
    return [ipaddress.ip_address(str(f[4][0]).partition("%")[0]) for f in found]


def estimate(text: str) -> int:
    """Tokens, on the safe side. Four letters are about one, and other scripts need more."""
    plain = sum(c.isascii() for c in text)
    return math.ceil(plain / 3.5) + (len(text) - plain)


def cost(price_in: Decimal, price_out: Decimal, tokens_in: int, tokens_out: int) -> Decimal:
    return (price_in * tokens_in + price_out * tokens_out) / Decimal(1_000_000)


class Places:
    """How many requests a provider answers at once."""

    def __init__(self, wait: float = 5) -> None:
        self.wait = wait
        self._used: dict[str, int] = {}
        self._free = threading.Condition()

    @contextmanager
    def take(self, name: str, most: int) -> Iterator[None]:
        with self._free:
            if not self._free.wait_for(lambda: self._used.get(name, 0) < most, timeout=self.wait):
                raise BlockedError("busy", f"{name} is busy with other requests.")
            self._used[name] = self._used.get(name, 0) + 1
        try:
            yield
        finally:
            with self._free:
                self._used[name] -= 1
                self._free.notify()
