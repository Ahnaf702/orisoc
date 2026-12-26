"""Response actions: what they are, who may start them, and what really happens.

Three things can carry out an action, and every action says which one did:
  simulation  Records what would have happened. Nothing outside changes. This is the default.
  platform    OriSOC does it: a block list that firewalls download, an escalation, a message.
  webhook     An outside system does it, such as a SOAR or EDR. OriSOC sends a signed request.

A person asks for an action and, when it is live, another person approves it. The assistant has
no way to do either: no code path leads from its answers to this module.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

import httpx
from psycopg.types.json import Json
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import IntelSettings
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.siem.schema import clean_ip

logger = logging.getLogger("response")

Adapter = Literal["simulation", "platform", "webhook"]
_DOMAIN = r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
_NAME = r"[\w.@$-]{1,254}"


@dataclass(frozen=True)
class Kind:
    title: str
    target: str  # what the target is
    adapters: tuple[Adapter, ...]
    undo: str = ""
    pattern: str = _NAME
    needs: tuple[str, ...] = ()  # parameters


_OUTSIDE: tuple[Adapter, ...] = ("simulation", "webhook")
_LISTED: tuple[Adapter, ...] = ("simulation", "platform", "webhook")
KINDS: dict[str, Kind] = {
    "isolate_host": Kind("Isolate a computer", "host", _OUTSIDE, "release_host"),
    "release_host": Kind("End the isolation of a computer", "host", _OUTSIDE),
    "block_ip": Kind("Block an address", "ip", _LISTED, "unblock_ip", r"[0-9a-f.:/]{2,49}"),
    "unblock_ip": Kind("Stop blocking an address", "ip", _LISTED, "", r"[0-9a-f.:/]{2,49}"),
    "block_domain": Kind("Block a domain", "domain", _LISTED, "unblock_domain", _DOMAIN),
    "unblock_domain": Kind("Stop blocking a domain", "domain", _LISTED, "", _DOMAIN),
    "block_url": Kind("Block a URL", "url", _LISTED, "unblock_url", r"https?://[^\s\"<>]{3,2000}"),
    "unblock_url": Kind("Stop blocking a URL", "url", _LISTED, "", r"https?://[^\s\"<>]{3,2000}"),
    "block_hash": Kind("Block a file by its hash", "hash", _LISTED, "unblock_hash",
                       r"[0-9a-f]{32}|[0-9a-f]{64}"),
    "unblock_hash": Kind("Stop blocking a file", "hash", _LISTED, "",
                         r"[0-9a-f]{32}|[0-9a-f]{64}"),
    "lock_user": Kind("Lock an account", "user", _OUTSIDE, "unlock_user"),
    "unlock_user": Kind("Unlock an account", "user", _OUTSIDE),
    "end_sessions": Kind("End the sessions of an account", "user", _OUTSIDE),
    "add_to_group": Kind("Add an account to a group", "user", _OUTSIDE, "remove_from_group",
                         needs=("group",)),
    "remove_from_group": Kind("Remove an account from a group", "user", _OUTSIDE, "add_to_group",
                              needs=("group",)),
    "run_program": Kind("Run an approved program on a computer", "host", _OUTSIDE,
                        needs=("program",)),
    "escalate_case": Kind("Escalate the case", "case", ("simulation", "platform")),
    "notify": Kind("Send a message to the response team", "text", ("simulation", "platform"),
                   pattern=r"[^\x00-\x1f]{3,500}"),
}  # fmt: skip


class ActionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=40)
    target: str = Field(min_length=1, max_length=2000)
    reason: str = Field(min_length=5, max_length=2000)
    adapter: Adapter = "simulation"
    parameters: dict[str, str] = Field(default_factory=dict, max_length=5)
    case_id: UUID | None = None
    alert_id: UUID | None = None


class Action(BaseModel):
    id: UUID
    kind: str
    title: str = ""
    target: str
    parameters: dict[str, Any]
    reason: str
    mode: str
    adapter: Adapter
    status: str
    case_id: UUID | None
    alert_id: UUID | None
    requested_by: str
    requested_at: datetime
    decided_by: str
    decided_at: datetime | None
    finished_at: datetime | None
    result: str
    can_undo: bool = False


class AuditStep(BaseModel):
    ts: datetime
    step: str
    actor: str
    details: dict[str, Any]


class Chain(BaseModel):
    is_intact: bool
    entries: int
    broken_at: int | None = None


_COLUMNS = ("id, kind, target, parameters, reason, mode, adapter, status, case_id, alert_id, "
            "requested_by, requested_at, decided_by, decided_at, finished_at, result")  # fmt: skip


class ResponseService:
    def __init__(
        self, pg: Postgres, settings: IntelSettings, *,
        escalate: Callable[[UUID, str], str], notify: Callable[[str], bool],
        transport: httpx.BaseTransport | None = None,
    ) -> None:  # fmt: skip
        self.pg = pg
        self.settings = settings
        self._escalate = escalate
        self._notify = notify
        self._client = httpx.Client(timeout=20, transport=transport, follow_redirects=False)
        self.protected = [p.strip().lower() for p in settings.response_protected.split(",")
                          if p.strip()]  # fmt: skip
        self.programs = [p.strip() for p in settings.response_approved_programs.split(",")
                         if p.strip()]  # fmt: skip

    # --- what is possible ---

    def available(self, adapter: Adapter) -> str:
        """An empty string when this adapter can be used, and the reason when it cannot."""
        if adapter == "simulation":
            return ""
        if self.settings.response_mode != "live":
            return "RESPONSE_MODE is simulation"
        if adapter == "webhook" and not self.settings.response_webhook_url.get_secret_value():
            return "RESPONSE_WEBHOOK_URL is not set"
        return ""

    def catalog(self) -> dict[str, Any]:
        reasons = {a: self.available(a) for a in ("simulation", "platform", "webhook")}
        return {
            "mode": self.settings.response_mode,
            "adapters": reasons,
            "programs": self.programs,
            "kinds": [
                {"kind": name, "title": k.title, "target": k.target, "needs": k.needs,
                 "adapters": [a for a in k.adapters if not reasons[a]], "can_undo": bool(k.undo)}
                for name, k in KINDS.items()
            ],
        }  # fmt: skip

    def _validate(self, data: ActionInput) -> tuple[Kind, str]:
        kind = KINDS.get(data.kind)
        if kind is None:
            raise BadRequestError(f"There is no action named {data.kind[:40]}.")
        if data.adapter not in kind.adapters:
            raise BadRequestError(f"This action cannot be carried out by {data.adapter}.")
        if reason := self.available(data.adapter):
            raise BadRequestError(f"Only a simulation is possible: {reason}.")
        if kind.target == "case":
            if data.case_id is None:
                raise BadRequestError("Name the case.")
            return kind, str(data.case_id)
        target = data.target.strip()
        if kind.target != "text":
            target = target if kind.target == "url" else target.lower()
        if not re.fullmatch(kind.pattern, target):
            raise BadRequestError(f"This is not a valid target. It has to be: {kind.target}.")
        if kind.target == "ip":
            target = self._checked_network(target)
        for name in kind.needs:
            if not re.fullmatch(r"[\w .@/:\\-]{1,200}", data.parameters.get(name, "")):
                raise BadRequestError(f"{name}: is required.")
        if unknown := set(data.parameters) - set(kind.needs):
            raise BadRequestError(f"{sorted(unknown)[0][:40]}: is not a parameter of this action.")
        if data.kind == "run_program" and data.parameters["program"] not in self.programs:
            raise ForbiddenError("This program is not on the list RESPONSE_APPROVED_PROGRAMS.")
        if not data.kind.startswith(("un", "release")):
            self._check_protected(kind.target, target)
        return kind, target

    @staticmethod
    def _checked_network(value: str) -> str:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise BadRequestError("This is not an address or a network.") from exc
        if network.prefixlen < (16 if network.version == 4 else 48):
            raise BadRequestError("This network is too large. Block at most a /16 or an IPv6 /48.")
        if network.is_loopback or network.is_multicast or network.is_unspecified:
            raise BadRequestError("This address cannot be blocked.")
        return str(network.network_address) if network.num_addresses == 1 else str(network)

    def _check_protected(self, kind: str, target: str) -> None:
        for entry in self.protected:
            hit = target == entry
            if kind == "ip" and (clean_ip(entry) or "/" in entry):
                one, two = ipaddress.ip_network(target), ipaddress.ip_network(entry, strict=False)
                hit = one.version == two.version and one.overlaps(two)
            elif kind in ("domain", "url"):
                host = httpx.URL(target).host if kind == "url" else target
                hit = host == entry or host.endswith(f".{entry}") or entry.endswith(f".{host}")
            elif kind in ("host", "user"):
                hit = target.split(".")[0] == entry.split(".")[0] or hit
            if hit:
                raise ForbiddenError(f"{entry} is protected, so no action may touch it.")

    # --- the steps ---

    def request(self, data: ActionInput, actor: str) -> Action:
        kind, target = self._validate(data)
        mode = "simulation" if data.adapter == "simulation" else "live"
        with self.pg.tx() as c:
            row = c.execute(
                "INSERT INTO response_actions (kind, target, parameters, reason, mode, adapter, "
                f"case_id, alert_id, requested_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
                f"RETURNING {_COLUMNS}",
                [data.kind, target, Json(data.parameters), data.reason.strip(), mode, data.adapter,
                 data.case_id, data.alert_id, actor],
            ).fetchone()  # fmt: skip
            action = self._read(row)
            self._audit(c, action.id, "requested", actor, {
                "kind": data.kind, "target": target, "adapter": data.adapter, "mode": mode,
                "reason": data.reason.strip(), "parameters": data.parameters,
            })  # fmt: skip
        if mode == "simulation":  # nothing outside changes, so nobody has to approve it
            return self._execute(action.id, actor)
        logger.info("approval_needed", extra={"action": str(action.id), "kind": kind.title})
        return action

    def decide(self, action_id: UUID, approve: bool, actor: str, note: str = "") -> Action:
        self.expire()
        with self.pg.tx() as c:
            action = self._locked(c, action_id)
            if action.status != "waiting":
                raise ConflictError(f"This action is not waiting. Its status is {action.status}.")
            if (
                approve
                and action.requested_by == actor
                and not self.settings.response_self_approval
            ):
                raise ForbiddenError("Another person has to approve what you asked for.")
            status = "running" if approve else "rejected"
            c.execute(
                "UPDATE response_actions SET status = %s, decided_by = %s, decided_at = now() "
                "WHERE id = %s", [status, actor, action_id]
            )  # fmt: skip
            self._audit(c, action_id, "approved" if approve else "rejected", actor, {"note": note})
        return self._execute(action_id, actor) if approve else self.get(action_id)

    def undo(self, action_id: UUID, reason: str, actor: str) -> Action:
        """Ask for the opposite. A live one needs an approval too."""
        done = self.get(action_id)
        if not done.can_undo:
            raise ConflictError("This action cannot be undone.")
        reverse = self.request(
            ActionInput(kind=KINDS[done.kind].undo, target=done.target, adapter=done.adapter,
                        parameters=done.parameters, case_id=done.case_id, alert_id=done.alert_id,
                        reason=reason),
            actor,
        )  # fmt: skip
        with self.pg.tx() as c:
            self._audit(c, action_id, "undo_requested", actor, {"by_action": str(reverse.id)})
        return reverse

    def _execute(self, action_id: UUID, actor: str) -> Action:
        action = self.get(action_id)
        started = time.monotonic()
        try:
            result = self._carry_out(action)
            status = "done"
        except Exception as exc:
            logger.exception("action_failed", extra={"action": str(action_id)})
            result = str(exc) if isinstance(exc, RuntimeError) else f"{type(exc).__name__}"
            status = "failed"
        with self.pg.tx() as c:
            c.execute(
                "UPDATE response_actions SET status = %s, result = %s, finished_at = now() "
                "WHERE id = %s", [status, result[:2000], action_id]
            )  # fmt: skip
            self._audit(c, action_id, status, "platform", {
                "result": result[:2000], "seconds": round(time.monotonic() - started, 2),
                "started_by": actor,
            })  # fmt: skip
            if status == "done" and (undone := _OPPOSITE.get(action.kind)):
                self._mark_undone(c, action, undone)
        return self.get(action_id)

    def _mark_undone(self, c: Any, action: Action, kinds: list[str]) -> None:
        rows = c.execute(
            "UPDATE response_actions SET status = 'rolled_back' WHERE kind = ANY(%s) "
            "AND target = %s AND adapter = %s AND status = 'done' AND id <> %s "
            "AND parameters = %s::jsonb AND requested_at < %s RETURNING id",
            [kinds, action.target, action.adapter, action.id, Json(action.parameters),
             action.requested_at],
        ).fetchall()  # fmt: skip
        for row in rows:
            self._audit(c, row["id"], "rolled_back", "platform", {"by_action": str(action.id)})

    def _carry_out(self, action: Action) -> str:
        if action.adapter == "simulation":
            what = KINDS[action.kind].title.lower()
            return f"Simulated: {what} ({action.target}). Nothing was changed."
        if action.adapter == "webhook":
            return self._call_webhook(action)
        if action.kind == "notify":
            if not self._notify(f"{action.target} (sent by {action.requested_by})"):
                raise RuntimeError("The message was not accepted. Check ALERT_WEBHOOK_URL.")
            return "The message was sent."
        if action.kind == "escalate_case" and action.case_id:
            return self._escalate(action.case_id, action.requested_by)
        verb, _, kind = action.kind.partition("_")
        if verb == "block":
            self.pg.run(
                "INSERT INTO blocklist (kind, value, action_id) VALUES (%s, %s, %s) "
                "ON CONFLICT (tenant, kind, value) DO UPDATE SET action_id = excluded.action_id, "
                "added_at = now()", [kind, action.target, action.id],
            )  # fmt: skip
            return "Added to the block list. Devices that download it act on their next update."
        removed = self.pg.run("DELETE FROM blocklist WHERE kind = %s AND value = %s",
                              [kind, action.target])  # fmt: skip
        return "Removed from the block list." if removed else "It was not on the block list."

    def _call_webhook(self, action: Action) -> str:
        body = json.dumps({
            "id": str(action.id), "tenant": self.pg.tenant, "action": action.kind,
            "target": action.target, "parameters": action.parameters, "reason": action.reason,
            "requested_by": action.requested_by, "approved_by": action.decided_by,
            "sent_at": datetime.now(UTC).isoformat(),
        }).encode()  # fmt: skip
        secret = self.settings.response_webhook_secret.get_secret_value().encode()
        signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
        try:
            reply = self._client.post(
                self.settings.response_webhook_url.get_secret_value(), content=body,
                headers={"Content-Type": "application/json", "Idempotency-Key": str(action.id),
                         "X-OriSOC-Signature": f"sha256={signature}",
                         "X-Vigitara-Signature": f"sha256={signature}"},  # until version 0.6
            )  # fmt: skip
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"The outside system did not answer ({type(exc).__name__}). Check there whether "
                "it did anything."
            ) from exc
        if reply.status_code >= 300:
            raise RuntimeError(f"The outside system answered with HTTP {reply.status_code}.")
        return f"The outside system accepted the request (HTTP {reply.status_code})."

    def expire(self) -> int:
        """Old requests lose their context, so they cannot be approved for ever."""
        limit = datetime.now(UTC) - timedelta(hours=self.settings.response_approval_hours)
        with self.pg.tx() as c:
            rows = c.execute(
                "UPDATE response_actions SET status = 'expired' WHERE status = 'waiting' "
                "AND requested_at < %s RETURNING id", [limit]
            ).fetchall()  # fmt: skip
            for row in rows:
                self._audit(c, row["id"], "expired", "platform", {})
        return len(rows)

    # --- reading ---

    @staticmethod
    def _read(row: Any) -> Action:
        action = Action(**row)
        kind = KINDS.get(action.kind)
        action.title = kind.title if kind else action.kind
        action.can_undo = bool(kind and kind.undo and action.status == "done")
        return action

    def _locked(self, c: Any, action_id: UUID) -> Action:
        row = c.execute(
            f"SELECT {_COLUMNS} FROM response_actions WHERE id = %s FOR UPDATE", [action_id]
        ).fetchone()
        if row is None:
            raise NotFoundError("This action does not exist.")
        return self._read(row)

    def get(self, action_id: UUID) -> Action:
        row = self.pg.one(f"SELECT {_COLUMNS} FROM response_actions WHERE id = %s", [action_id])
        if row is None:
            raise NotFoundError("This action does not exist.")
        return self._read(row)

    def recent(self, status: str = "", limit: int = 100) -> list[Action]:
        self.expire()
        rows = self.pg.all(
            f"SELECT {_COLUMNS} FROM response_actions WHERE %(s)s = '' OR status = %(s)s "
            "ORDER BY status <> 'waiting', requested_at DESC LIMIT %(limit)s",
            {"s": status, "limit": limit},
        )
        return [self._read(r) for r in rows]

    def steps(self, action_id: UUID) -> list[AuditStep]:
        rows = self.pg.all(
            "SELECT ts, step, actor, details FROM response_audit WHERE action_id = %s ORDER BY id",
            [action_id],
        )
        return [AuditStep(**r) for r in rows]

    def blocklist(self, kind: str) -> list[str]:
        rows = self.pg.all(
            "SELECT value FROM blocklist WHERE kind = %s AND (expires_at IS NULL "
            "OR expires_at > now()) ORDER BY value", [kind]
        )  # fmt: skip
        return [r["value"] for r in rows]

    # --- the audit chain ---

    def _audit(self, c: Any, action_id: UUID, step: str, actor: str,
               details: dict[str, Any]) -> None:  # fmt: skip
        # One writer at a time, so that every entry knows the one before it.
        c.execute("SELECT pg_advisory_xact_lock(hashtext('response ' || current_tenant()))")
        last = c.execute("SELECT hash FROM response_audit ORDER BY id DESC LIMIT 1").fetchone()
        previous = last["hash"] if last else ""
        now = datetime.now(UTC)
        c.execute(
            "INSERT INTO response_audit (action_id, ts, step, actor, details, previous, hash) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [action_id, now, step, actor, Json(details), previous,
             _digest(previous, action_id, now, step, actor, details)],
        )  # fmt: skip

    def verify(self) -> Chain:
        """Recompute every hash. A change made behind the application's back shows up here."""
        previous, count = "", 0
        rows = self.pg.all("SELECT * FROM response_audit ORDER BY id")
        for row in rows:
            count += 1
            expected = _digest(previous, row["action_id"], row["ts"], row["step"], row["actor"],
                               row["details"])  # fmt: skip
            if row["previous"] != previous or row["hash"] != expected:
                return Chain(is_intact=False, entries=len(rows), broken_at=count)
            previous = row["hash"]
        return Chain(is_intact=True, entries=count)


_OPPOSITE: dict[str, list[str]] = {}
for _name, _kind in KINDS.items():
    if _kind.undo:
        _OPPOSITE.setdefault(_kind.undo, []).append(_name)


def _digest(previous: str, action_id: UUID, ts: datetime, step: str, actor: str,
            details: dict[str, Any]) -> str:  # fmt: skip
    text = json.dumps(
        [previous, str(action_id), ts.astimezone(UTC).isoformat(), step, actor, details],
        sort_keys=True,
    )
    return hashlib.sha256(text.encode()).hexdigest()


def blocklist_token(jwt_secret: str, tenant: str) -> str:
    """The secret part of the block list's address. It needs no storage, and changes with
    JWT_SECRET."""
    return hmac.new(jwt_secret.encode(), f"blocklist:{tenant}".encode(), hashlib.sha256).hexdigest()
