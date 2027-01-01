"""Log files that other systems put into object storage, such as a cloud, a proxy or an archive."""

import gzip
import io
import zlib
from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import Field

from app.siem.inputs.base import (
    Common,
    Fetched,
    Input,
    InputError,
    SecretName,
    first_line,
    register,
)
from app.siem.object_storage import S3, Object, StorageError
from app.siem.pipeline import split_body

MAX_OBJECT = 256 * 1024 * 1024  # bytes after decompression
AT_ONCE = 20_000  # records
PAGES = 20


@register
class ObjectStorageInput(Input):
    """Reads each object once. The position names the object that is being read and how many of its
    records were stored, so a restart goes on in the middle of a file."""

    kind, title = "object_storage", "Object storage (S3 protocol)"
    transport: Any = None  # for tests

    class Settings(Common):
        endpoint: str = Field(max_length=500, pattern=r"^https?://[A-Za-z0-9.:\[\]-]+/?$")
        bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
        region: str = Field(default="us-east-1", pattern=r"^[a-z0-9-]{2,40}$")
        prefix: str = Field(default="", max_length=500, pattern=r"^[A-Za-z0-9_./=-]*$")
        suffix: str = Field(default="", max_length=40, pattern=r"^[A-Za-z0-9_.-]*$")
        key_id: str = Field(min_length=1, max_length=200)
        secret_file: SecretName
        # Names that grow with the time need one short request. Otherwise all objects of the prefix
        # are listed, and their time says what is new.
        order: Literal["name", "time"] = "name"

    def _open(self) -> S3:
        s = self.s
        return S3(s.endpoint.rstrip("/"), s.bucket, s.region, s.key_id, self.setup.secret(s.secret_file),
                  transport=self.transport)  # fmt: skip

    def fetch(self, position: dict[str, Any]) -> Fetched:
        store = self._open()
        try:
            return self._fetch(store, position)
        except StorageError as exc:
            raise InputError(exc.message, exc.kind) from exc  # type: ignore[arg-type]
        finally:
            store.close()

    def _fetch(self, store: S3, position: dict[str, Any]) -> Fetched:
        found = self._next(store, position)
        if found is None:
            return Fetched([], position)
        done = position.get("records", 0) if position.get("object") == found.key else 0
        finished = {**position, "after": found.key, "object": "", "records": 0,
                    "time": found.modified.isoformat(),
                    "seen": self._seen(position, found)}  # fmt: skip
        if found.size > MAX_OBJECT:
            return Fetched([], finished, more=True, refused=1,
                           why=f"{found.key} is larger than {MAX_OBJECT // 1024**2} MB")  # fmt: skip
        try:
            records = split_body(_unpacked(store.get(found.key)))
        except (OSError, EOFError, zlib.error, ValueError) as exc:
            return Fetched([], finished, more=True, refused=1,
                           why=f"{found.key} cannot be read: {first_line(exc)}")  # fmt: skip
        part = records[done : done + AT_ONCE]
        if done + len(part) < len(records):
            return Fetched(
                part, {**position, "object": found.key, "records": done + len(part)}, more=True
            )
        return Fetched(part, finished, more=True)

    def _next(self, store: S3, position: dict[str, Any]) -> Object | None:
        s, after = self.s, position.get("after", "")
        if s.order == "name":
            while True:
                page = store.list(s.prefix, after)
                found = next((o for o in page if o.size and o.key.endswith(s.suffix)), None)
                if found or len(page) < 1000:
                    return found
                after = page[-1].key
        since, seen = position.get("time", ""), position.get("seen", {})
        limit = datetime.fromisoformat(since) - timedelta(minutes=15) if since else None
        new: list[Object] = []
        last = ""
        for _ in range(PAGES):
            page = store.list(s.prefix, last)
            new += [o for o in page if o.size and o.key.endswith(s.suffix)
                    and (limit is None or o.modified >= limit) and seen.get(o.key) != o.etag]  # fmt: skip
            if len(page) < 1000:
                return min(new, key=lambda o: (o.modified, o.key), default=None)
            last = page[-1].key
        raise InputError(f"There are more than {PAGES * 1000:,} objects. Use a narrower prefix, or names "
                         'that grow with the time and the order "name".', "config")  # fmt: skip

    def _seen(self, position: dict[str, Any], found: Object) -> dict[str, str]:
        """Objects of the last minutes, because several can have the same time."""
        if self.s.order == "name":
            return {}
        seen = {**position.get("seen", {}), found.key: found.etag}
        return dict(list(seen.items())[-5000:])


def _unpacked(data: bytes) -> bytes:
    """gzip by its first bytes, whatever the name says. A file that grows without end is refused."""
    if data[:2] != b"\x1f\x8b":
        return data
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as file:
        content = file.read(MAX_OBJECT + 1)
    if len(content) > MAX_OBJECT:
        raise ValueError("it is too large after decompression")
    return content
