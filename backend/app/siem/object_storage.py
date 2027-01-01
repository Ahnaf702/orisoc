"""Storage that speaks the protocol of S3, and WebHDFS: for archives that nobody can change, and
for logs that other systems put there.

Requests are signed with Signature Version 4, whose rules are public. Nothing follows a redirect to
another server, except the one of WebHDFS, which names the data node that takes the file.
"""

import base64
import hashlib
import hmac
import xml.etree.ElementTree as ElementTree
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from app.core.errors import BadRequestError, UpstreamError

MAX_LISTING = 20 * 1024 * 1024
EMPTY = hashlib.sha256(b"").hexdigest()


class StorageError(UpstreamError):
    """`kind` is auth, config or network, as for every other input."""

    code = "storage_error"

    def __init__(self, message: str, kind: str = "network") -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class Object:
    key: str
    size: int
    etag: str
    modified: datetime


@dataclass(frozen=True)
class Lock:
    mode: str = ""  # COMPLIANCE or GOVERNANCE, as the storage reports it
    until: datetime | None = None


def _sign(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


class S3:
    def __init__(
        self, endpoint: str, bucket: str, region: str, key_id: str, secret: str, *,
        session_token: str = "", transport: httpx.BaseTransport | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        parts = urlsplit(endpoint)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.path.strip("/"):
            raise BadRequestError("The address of the storage looks like https://storage.example.")
        self.bucket, self.region = bucket, region
        self._key_id, self._secret, self._token, self._now = key_id, secret, session_token, now
        self._host = parts.netloc
        # The bucket in the path works everywhere, also where no wildcard certificate exists.
        self._client = httpx.Client(base_url=f"{parts.scheme}://{parts.netloc}", timeout=60,
                                    follow_redirects=False, transport=transport)  # fmt: skip

    def close(self) -> None:
        self._client.close()

    def _request(
        self, method: str, key: str = "", query: dict[str, str] | None = None, body: bytes = b"",
        headers: dict[str, str] | None = None, *, may_miss: bool = False,
    ) -> httpx.Response:  # fmt: skip
        now = self._now()
        path = quote(f"/{self.bucket}" + (f"/{key}" if key else ""), safe="/-_.~")
        asked = "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}"
                         for k, v in sorted((query or {}).items()))  # fmt: skip
        digest = hashlib.sha256(body).hexdigest() if body else EMPTY
        stamp, day = f"{now:%Y%m%dT%H%M%SZ}", f"{now:%Y%m%d}"
        signed = {**{k.lower(): v for k, v in (headers or {}).items()}, "host": self._host,
                  "x-amz-content-sha256": digest, "x-amz-date": stamp}  # fmt: skip
        if self._token:
            signed["x-amz-security-token"] = self._token
        names = ";".join(sorted(signed))
        canonical = "\n".join([
            method, path, asked, *(f"{k}:{' '.join(signed[k].split())}" for k in sorted(signed)), "",
            names, digest,
        ])  # fmt: skip
        scope = f"{day}/{self.region}/s3/aws4_request"
        text = "\n".join(
            ["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()]
        )
        key_bytes = f"AWS4{self._secret}".encode()
        for part in (day, self.region, "s3", "aws4_request"):
            key_bytes = _sign(key_bytes, part)
        signature = hmac.new(key_bytes, text.encode(), hashlib.sha256).hexdigest()
        signed["authorization"] = (f"AWS4-HMAC-SHA256 Credential={self._key_id}/{scope}, "
                                   f"SignedHeaders={names}, Signature={signature}")  # fmt: skip
        try:
            response = self._client.request(method, f"{path}?{asked}" if asked else path,
                                            content=body or None, headers=signed)  # fmt: skip
        except httpx.HTTPError as exc:
            raise StorageError(f"The storage cannot be reached ({type(exc).__name__}).") from exc
        if response.status_code == 404 and may_miss:
            return response
        if response.status_code >= 300:
            code = _error_code(response.content)
            kind = "auth" if response.status_code in (401, 403) else "config"
            raise StorageError(f"The storage refused the request (HTTP {response.status_code}"
                               f"{', ' + code if code else ''}).", kind)  # fmt: skip
        return response

    def put(self, key: str, data: bytes, *, keep_until: datetime | None = None,
            mode: str = "COMPLIANCE") -> None:  # fmt: skip
        """With `keep_until` nobody can delete or replace this version before that time."""
        headers = {
            "content-type": "application/octet-stream",
            # The storage refuses what arrived damaged. Object Lock needs one of these.
            "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(data).digest()).decode(),
            "content-md5": base64.b64encode(
                hashlib.md5(data, usedforsecurity=False).digest()
            ).decode(),
        }
        if keep_until:
            headers["x-amz-object-lock-mode"] = mode
            headers["x-amz-object-lock-retain-until-date"] = (
                keep_until.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))  # fmt: skip
        self._request("PUT", key, body=data, headers=headers)

    def exists(self, key: str) -> bool:
        return self._request("HEAD", key, may_miss=True).status_code == 200

    def lock(self, key: str) -> Lock:
        """What the storage says, which is the only thing that counts."""
        head = self._request("HEAD", key).headers
        until = head.get("x-amz-object-lock-retain-until-date", "")
        return Lock(head.get("x-amz-object-lock-mode", ""),
                    datetime.fromisoformat(until.replace("Z", "+00:00")) if until else None)  # fmt: skip

    def get(self, key: str, start: int = 0, size: int = 0) -> bytes:
        headers = {"range": f"bytes={start}-{start + size - 1}"} if size else {}
        return self._request("GET", key, headers=headers).content

    def list(self, prefix: str = "", after: str = "", most: int = 1000) -> list[Object]:
        """In the order of the keys, from the one after `after`."""
        query = {"list-type": "2", "max-keys": str(most), "prefix": prefix}
        if after:
            query["start-after"] = after
        content = self._request("GET", query=query).content
        if len(content) > MAX_LISTING or b"<!DOCTYPE" in content[:2000] or b"<!ENTITY" in content:
            raise StorageError("The storage returned a list that cannot be read.", "config")
        try:
            tree = ElementTree.fromstring(content)  # noqa: S314  # no DTD, so no entities
        except ElementTree.ParseError as exc:
            raise StorageError(
                "The storage returned a list that cannot be read.", "config"
            ) from exc
        space = tree.tag.partition("}")[0] + "}" if tree.tag.startswith("{") else ""
        found = []
        for item in tree.iter(f"{space}Contents"):

            def text(name: str, item: Any = item) -> str:
                return item.findtext(f"{space}{name}") or ""

            found.append(Object(text("Key"), int(text("Size") or 0), text("ETag").strip('"'),
                                datetime.fromisoformat(text("LastModified").replace("Z", "+00:00"))))  # fmt: skip
        return found


def _error_code(content: bytes) -> str:
    start, end = content.find(b"<Code>"), content.find(b"</Code>")
    code = content[start + 6 : end].decode("ascii", "replace") if 0 <= start < end else ""
    return code if code.isalnum() and len(code) < 60 else ""


class WebHdfs:
    """The REST interface of HDFS. A file there can be changed by whoever has the right, so an
    archive on HDFS is a copy, and is not reported as locked."""

    def __init__(
        self, endpoint: str, folder: str, user: str, *, token: str = "",
        transport: httpx.BaseTransport | None = None,
    ) -> None:  # fmt: skip
        parts = urlsplit(endpoint)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise BadRequestError(
                "The address of the name node looks like https://namenode.example:9871."
            )
        self._base = f"{parts.scheme}://{parts.netloc}/webhdfs/v1"
        self._folder = "/" + folder.strip("/")
        self._who = {"delegation": token} if token else {"user.name": user}
        self._client = httpx.Client(timeout=60, follow_redirects=False, transport=transport)

    def close(self) -> None:
        self._client.close()

    def _send(self, method: str, url: str, **more: Any) -> httpx.Response:
        try:
            response = self._client.request(method, url, **more)
        except httpx.HTTPError as exc:
            raise StorageError(f"HDFS cannot be reached ({type(exc).__name__}).") from exc
        if response.status_code >= 400:
            kind = "auth" if response.status_code in (401, 403) else "config"
            raise StorageError(f"HDFS refused the request (HTTP {response.status_code}).", kind)
        return response

    def _url(self, name: str) -> str:
        return self._base + quote(f"{self._folder}/{name.lstrip('/')}", safe="/-_.~")

    def put(self, name: str, data: bytes) -> None:
        """Two steps: the name node says where, and the data node takes the content."""
        first = self._send("PUT", self._url(name), params={
            "op": "CREATE", "overwrite": "false", "noredirect": "true", **self._who})  # fmt: skip
        place = first.headers.get("location", "")
        if not place:
            try:
                place = str(first.json()["Location"])
            except (ValueError, KeyError) as exc:
                raise StorageError("HDFS did not say where to write.", "config") from exc
        if urlsplit(place).scheme != urlsplit(self._base).scheme:
            raise StorageError(
                "HDFS wants the content without encryption. That was refused.", "config"
            )
        self._send("PUT", place, content=data, headers={"content-type": "application/octet-stream"})

    def get(self, name: str) -> bytes:
        first = self._send(
            "GET", self._url(name), params={"op": "OPEN", "noredirect": "true", **self._who}
        )
        place = first.headers.get("location", "")
        if not place and "json" in first.headers.get("content-type", ""):
            place = str(first.json().get("Location", ""))
        return self._send("GET", place).content if place else first.content

    def size(self, name: str) -> int:
        found = self._send(
            "GET", self._url(name), params={"op": "GETFILESTATUS", **self._who}
        ).json()
        return int(found["FileStatus"]["length"])
