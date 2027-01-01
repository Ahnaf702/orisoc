"""Requests to products of other makers that an administrator connected: one place for TLS, for
errors without secrets, and for the rule that no answer leads to another server."""

import json
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.errors import BadRequestError, UpstreamError

MAX_ANSWER = 20 * 1024 * 1024


class OutsideError(UpstreamError):
    """`is_unsure` means: the request was sent, and nobody knows whether it did something."""

    code = "outside_system_error"

    def __init__(
        self, message: str, *, status: int = 0, is_unsure: bool = False, wait: float = 0
    ) -> None:
        super().__init__(message)
        self.status, self.is_unsure, self.wait = status, is_unsure, wait


def check_address(value: str) -> str:
    parts = urlsplit(value.strip().rstrip("/"))
    if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise BadRequestError("The address has to begin with https://.")
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise BadRequestError(
            "Give only the address of the server. Passwords belong into a credential."
        )
    if parts.hostname in ("169.254.169.254", "metadata.google.internal"):
        raise BadRequestError("This address is not allowed.")
    return value.strip().rstrip("/")


class Outside:
    def __init__(
        self, name: str, address: str, headers: dict[str, str], *, timeout: float = 30,
        auth: tuple[str, str] | None = None, transport: httpx.BaseTransport | None = None,
    ) -> None:  # fmt: skip
        self.name = name
        self._client = httpx.Client(
            base_url=check_address(address), headers={"Accept": "application/json", **headers},
            auth=auth, timeout=timeout, follow_redirects=False, transport=transport,
        )  # fmt: skip

    def close(self) -> None:
        self._client.close()

    def send(
        self, method: str, path: str, body: Any = None, query: dict[str, str] | None = None
    ) -> Any:
        try:
            response = self._client.request(method, path, json=body, params=query)
        except httpx.ConnectError as exc:
            raise OutsideError(f"{self.name} cannot be reached.") from exc
        except httpx.HTTPError as exc:
            raise OutsideError(f"{self.name} did not answer ({type(exc).__name__}).",
                               is_unsure=method not in ("GET", "HEAD")) from exc  # fmt: skip
        status = response.status_code
        if status == 429:
            header = response.headers.get("retry-after", "")
            raise OutsideError(f"{self.name} wants fewer requests.", status=429,
                               wait=float(header) if header.isdigit() else 60)  # fmt: skip
        if status >= 300:
            what = {401: "the sign-in was refused", 403: "the account may not do this",
                    404: "it does not exist"}.get(status, f"HTTP {status}")  # fmt: skip
            raise OutsideError(f"{self.name}: {what}.", status=status,
                               is_unsure=status >= 500 and method != "GET")  # fmt: skip
        if len(response.content) > MAX_ANSWER:
            raise OutsideError(f"{self.name} sent an answer that is too large.")
        if not response.content:
            return {}
        try:
            return response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            raise OutsideError(f"{self.name} sent an answer that cannot be read.") from exc
