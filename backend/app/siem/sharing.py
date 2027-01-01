"""Indicators that other organizations may have, as STIX 2.1.

Nothing is shared by itself. Somebody proposes an indicator with its origin and its marking, another
person releases it, and it goes only to the named recipients whose level allows the marking. Each
recipient has an address of its own. What is taken back stays in the list as revoked, so that the
others learn of it.
"""

import hashlib
import hmac
import ipaddress
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.store import Store

Marking = Literal["clear", "green", "amber", "amber_strict", "red"]
ORDER: tuple[Marking, ...] = ("clear", "green", "amber", "amber_strict", "red")
_FORMS = {
    "domain": r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
    "url": r"https?://[^\s\"'<>\\]{3,2000}", "hash": r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}",
}  # fmt: skip


class Recipient(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contact: str = Field(min_length=3, max_length=254)
    highest: Marking = "green"
    token_sha256: str = Field(default="", max_length=64)
    is_enabled: bool = True


class SharedInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["ip", "domain", "url", "hash"]
    value: str = Field(min_length=3, max_length=2000)
    description: str = Field(min_length=5, max_length=2000)
    origin: str = Field(min_length=2, max_length=300)  # where it comes from
    license: str = Field(default="own", max_length=200)  # whether it may be passed on
    marking: Marking = "amber"
    confidence: int = Field(default=50, ge=0, le=100)
    days: int = Field(default=30, ge=1, le=365)
    recipients: list[str] = Field(min_length=1, max_length=100)

    @field_validator("value")
    @classmethod
    def _value(cls, value: str) -> str:
        return value.strip()


def _checked(data: SharedInput, own: list[str]) -> str:
    value = data.value if data.kind == "url" else data.value.lower()
    if data.kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise BadRequestError("This is not an address.") from exc
        if not address.is_global:
            raise BadRequestError(
                "An internal address tells others about your network and helps nobody."
            )
        return str(address)
    if not re.fullmatch(_FORMS[data.kind], value):
        raise BadRequestError(f"This is not a valid {data.kind}.")
    host = re.sub(r"^https?://([^/:?#]+).*$", r"\1", value).lower() if data.kind == "url" else value
    if data.kind != "hash" and any(host == d or host.endswith(f".{d}") for d in own):
        raise BadRequestError("This name belongs to your own organization.")
    return value


def pattern(kind: str, value: str) -> str:
    """A STIX pattern. A quote or backslash in a value would end the text, so both are escaped."""
    safe = value.replace("\\", "\\\\").replace("'", "\\'")
    if kind == "ip":
        name = "ipv6-addr" if ":" in value else "ipv4-addr"
        return f"[{name}:value = '{safe}']"
    if kind == "hash":
        name = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'"}[len(value)]
        return f"[file:hashes.{name} = '{safe}']"
    return f"[{'domain-name' if kind == 'domain' else 'url'}:value = '{safe}']"


def _marking_id(marking: str) -> str:
    return f"marking-definition--{uuid5(NAMESPACE_URL, f'orisoc:tlp:2.0:{marking}')}"


def _time(value: datetime) -> str:
    return (
        value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"
    )


class SharingService:
    def __init__(self, pg: Postgres, own_domains: str) -> None:
        self.pg = pg
        self.own = [d.strip().lower() for d in own_domains.split(",") if d.strip()]
        self.recipients = Store(pg, "recipient", Recipient, "recipient")

    def add_recipient(self, name: str, contact: str, highest: Marking, actor: str) -> str:
        """The address is shown once. Only its hash is stored."""
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.recipients.create(name, Recipient(
            contact=contact, highest=highest, token_sha256=digest), actor)  # fmt: skip
        return token

    def propose(self, data: SharedInput, actor: str) -> dict[str, Any]:
        value = _checked(data, self.own)
        known = {r.name: r.data for r in self.recipients.all()}
        for name in data.recipients:
            if name not in known:
                raise BadRequestError(f"There is no recipient named {name}.")
            if ORDER.index(data.marking) > ORDER.index(known[name].highest):
                raise BadRequestError(f"{name} may not get what is marked {data.marking}.")
        row = self.pg.one(
            "INSERT INTO shared_indicators (kind, value, description, origin, license, marking, confidence, "
            "valid_until, recipients, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            [data.kind, value, data.description, data.origin, data.license, data.marking, data.confidence,
             datetime.now(UTC) + timedelta(days=data.days), data.recipients, actor])  # fmt: skip
        return {k: v for k, v in dict(row or {}).items() if k != "tenant"}

    def all(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in r.items() if k != "tenant"} for r in self.pg.all(
            "SELECT * FROM shared_indicators ORDER BY created_at DESC LIMIT 1000")]  # fmt: skip

    def decide(
        self, indicator_id: UUID, actor: str, *, share: bool, is_same: bool
    ) -> dict[str, Any]:
        if share and is_same:
            raise ForbiddenError("Somebody else has to release what you propose.")
        return self._move(indicator_id, "waiting", "shared" if share else "rejected", actor)

    def revoke(self, indicator_id: UUID, actor: str) -> dict[str, Any]:
        return self._move(indicator_id, "shared", "revoked", actor)

    def proposer(self, indicator_id: UUID) -> str:
        row = self.pg.one("SELECT created_by FROM shared_indicators WHERE id = %s", [indicator_id])
        if row is None:
            raise NotFoundError("This indicator does not exist.")
        return str(row["created_by"])

    def _move(self, indicator_id: UUID, before: str, after: str, actor: str) -> dict[str, Any]:
        row = self.pg.one(
            "UPDATE shared_indicators SET status = %s, decided_by = %s, modified_at = now() WHERE id = %s "
            "AND status = %s RETURNING id, kind, value, status", [after, actor, indicator_id, before])  # fmt: skip
        if row is None:
            raise ConflictError(f"This indicator is not {before}.")
        return dict(row)

    def feed(self, recipient: str, token: str) -> dict[str, Any]:
        found = self.recipients.named(recipient)
        given = hashlib.sha256(token.encode()).hexdigest()
        # The same answer for a wrong name and a wrong token.
        if not hmac.compare_digest(given, found.data.token_sha256 if found else "0" * 64) or not (
            found and found.data.is_enabled
        ):  # fmt: skip
            raise NotFoundError("This address does not exist.")
        allowed = list(ORDER[: ORDER.index(found.data.highest) + 1])
        rows = self.pg.all(
            "SELECT * FROM shared_indicators WHERE %s = ANY(recipients) AND marking = ANY(%s) AND "
            # Also what was taken back, until the day on which it would have ended anyway.
            "status IN ('shared', 'revoked') AND valid_until > now() ORDER BY modified_at LIMIT 10000",
            [found.name, allowed])  # fmt: skip
        who = f"identity--{uuid5(NAMESPACE_URL, f'orisoc:{self.pg.tenant}')}"
        objects: list[dict[str, Any]] = [{
            "type": "identity", "spec_version": "2.1", "id": who, "name": "OriSOC",
            "identity_class": "organization", "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z"}]  # fmt: skip
        for marking in dict.fromkeys(r["marking"] for r in rows):
            name = marking.replace("_", "+")
            objects.append({
                "type": "marking-definition", "spec_version": "2.1", "id": _marking_id(marking),
                "created": "2026-01-01T00:00:00.000Z", "created_by_ref": who,
                # As a statement, which the standard knows. Its own TLP markings are of version 1.
                "definition_type": "statement", "definition": {"statement": f"TLP:{name.upper()}"}})  # fmt: skip
        objects += [{
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{r['id']}", "created_by_ref": who,
            "created": _time(r["created_at"]), "modified": _time(r["modified_at"]),
            "description": r["description"], "pattern_type": "stix", "pattern": pattern(r["kind"], r["value"]),
            "valid_from": _time(r["created_at"]), "valid_until": _time(r["valid_until"]),
            "confidence": r["confidence"], "revoked": r["status"] == "revoked",
            "object_marking_refs": [_marking_id(r["marking"])]} for r in rows]  # fmt: skip
        self.pg.run(
            "INSERT INTO shared_reads (recipient, objects) VALUES (%s, %s)", [found.name, len(rows)]
        )
        return {"type": "bundle", "id": f"bundle--{uuid5(NAMESPACE_URL, f'{who}{datetime.now(UTC)}')}",
                "objects": objects}  # fmt: skip
