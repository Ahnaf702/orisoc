"""Indicators and inventories."""

import re
import time
from typing import Any

from pydantic import Field

from app.siem.inputs.base import (
    Fetched,
    InputError,
    Records,
    register,
)
from app.siem.inputs.web import HttpBase, HttpSettings


@register
class TaxiiInput(HttpBase):
    """A collection of a TAXII 2.1 server with STIX indicators."""

    kind, title = "taxii", "STIX/TAXII 2.1 collection"
    delivers = "indicators"

    class Settings(HttpSettings):
        collection: str = Field(pattern=r"^[A-Za-z0-9_-]{1,100}$")  # url is the API root
        score: int = Field(default=70, ge=1, le=100)  # when the indicator has no confidence
        valid_days: int = Field(default=90, ge=1, le=3650)
        interval_seconds: int = Field(default=3600, ge=60, le=86_400)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        params: dict[str, Any] = {"match[type]": "indicator", "limit": self.s.batch}
        if position.get("added_after"):
            params["added_after"] = position["added_after"]
        if position.get("next"):
            params["next"] = position["next"]
        reply = self._call(
            "GET", f"{self.s.url.rstrip('/')}/collections/{self.s.collection}/objects/",
            params=params, headers={"Accept": "application/taxii+json;version=2.1"},
        )  # fmt: skip
        envelope = self._decode(reply)
        added = reply.headers.get("X-TAXII-Date-Added-Last") or position.get("added_after")
        more = bool(envelope.get("more") and envelope.get("next"))
        after = {"next": envelope["next"], "added_after": position.get("added_after"),
                 "newest": added} if more else {"added_after": added}  # fmt: skip
        return Fetched(list(envelope.get("objects") or []), after, more=more)


@register
class IndicatorListInput(HttpBase):
    """A text or CSV file with one indicator per line, as many free feeds offer it."""

    kind, title = "indicator_list", "Indicator list from a web address"
    delivers = "indicators"

    class Settings(HttpSettings):
        score: int = Field(default=60, ge=1, le=100)
        valid_days: int = Field(default=7, ge=1, le=3650)
        column: int = Field(default=1, ge=1, le=50)
        interval_seconds: int = Field(default=3600, ge=300, le=86_400)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        # An unchanged list is read again in time, or its indicators would reach their last day.
        recent = time.time() - float(position.get("read_at", 0)) < self.s.valid_days * 43_200
        headers = {"If-None-Match": position["etag"]} if position.get("etag") and recent else {}
        reply = self._call("GET", self.s.url, headers=headers)
        if reply.status_code == 304:
            return Fetched([], position)
        records: Records = []
        for line in reply.text.splitlines()[:500_000]:
            line = line.strip()
            if not line or line[0] in "#;/":
                continue
            cells = [c.strip().strip('"') for c in re.split(r"[,;\t]", line)]
            if len(cells) >= self.s.column:
                records.append(cells[self.s.column - 1].split(" ")[0])
        return Fetched(records, {"etag": reply.headers.get("etag", ""), "read_at": time.time()})


@register
class CmdbInput(HttpBase):
    """An inventory that offers its assets as JSON, such as the table API of a CMDB."""

    kind, title = "cmdb", "Asset inventory (CMDB) with a JSON API"
    delivers = "assets"

    class Settings(HttpSettings):
        items: str = Field(default="", pattern=r"^[A-Za-z0-9_.]{0,100}$")
        # Our field: their field. name is required.
        mapping: dict[str, str] = Field(default={"name": "name"}, max_length=15)
        interval_seconds: int = Field(default=86_400, ge=300, le=604_800)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        data = self._json("GET", self.s.url)
        for part in filter(None, self.s.items.split(".")):
            data = data.get(part) if isinstance(data, dict) else None
        if not isinstance(data, list):
            raise InputError("The answer holds no list at this place.", "data")
        records: Records = []
        for item in data:
            record = {}
            for ours, theirs in self.s.mapping.items():
                value: Any = item
                for part in theirs.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if value not in (None, ""):
                    record[ours] = value
            records.append(record)
        return Fetched(records, {})
