"""Cases and the tickets of a service desk: Jira (REST API 2) and ServiceNow (Table API).

OriSOC makes the ticket and adds the notes that people marked for it. It reads the state, the
assignee and the comments of the desk back. It never closes a case because a ticket was closed:
when both differ, somebody looks at it.

A ticket is asked for once. When nobody knows whether it was made, the link says so, and a person
enters its number or tries again.
"""

import hashlib
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol
from uuid import UUID

import httpx
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.errors import AppError, BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.services.credentials import CredentialService
from app.services.store import Store
from app.siem.cases import Case, CaseService
from app.siem.outside import Outside, OutsideError, check_address

logger = logging.getLogger("desks")
MAX_TRIES = 8


class Desk(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["jira", "servicenow"]
    is_enabled: bool = False  # nothing leaves before somebody turns it on
    address: str = Field(max_length=500)
    username: str = Field(default="", max_length=254)  # empty: the credential is a bearer token
    credential: str = Field(min_length=1, max_length=100)
    project: str = Field(default="", max_length=60)  # Jira: the key of the project
    ticket_type: str = Field(default="Task", max_length=60)  # Jira: the name of the issue type
    table: str = Field(default="incident", pattern=r"^[a-z][a-z0-9_]{0,60}$")  # ServiceNow
    send_title: bool = False  # the title of a case can name people. Otherwise only its number

    @model_validator(mode="after")
    def _complete(self) -> "Desk":
        if self.kind == "jira" and not self.project:
            raise ValueError("Jira needs the key of a project")
        if self.kind == "servicenow" and not self.username:
            raise ValueError("ServiceNow needs a user")
        return self


class Ticket(BaseModel):
    id: str
    url: str
    state: str = ""
    is_done: bool = False
    assignee: str = ""
    comments: list[dict[str, str]] = []  # id, author, text


class Client(Protocol):
    def create(self, title: str, text: str) -> Ticket: ...
    def read(self, ticket_id: str) -> Ticket: ...
    def comment(self, ticket_id: str, text: str) -> str: ...
    def close(self) -> None: ...


class Jira:
    def __init__(self, outside: Outside, desk: Desk) -> None:
        self.out, self.desk = outside, desk

    def close(self) -> None:
        self.out.close()

    def _url(self, key: str) -> str:
        return f"{self.desk.address.rstrip('/')}/browse/{key}"

    def create(self, title: str, text: str) -> Ticket:
        made = self.out.send("POST", "/rest/api/2/issue", {"fields": {
            "project": {"key": self.desk.project}, "summary": title[:250], "description": text[:30_000],
            "issuetype": {"name": self.desk.ticket_type}}})  # fmt: skip
        if not isinstance(made, dict) or not made.get("key"):
            raise OutsideError("Jira did not name the ticket.", is_unsure=True)
        return Ticket(id=str(made["key"]), url=self._url(str(made["key"])))

    def read(self, ticket_id: str) -> Ticket:
        found = self.out.send("GET", f"/rest/api/2/issue/{_part(ticket_id)}",
                              query={"fields": "status,assignee"})  # fmt: skip
        fields = found.get("fields") or {}
        status = fields.get("status") or {}
        comments = self.out.send("GET", f"/rest/api/2/issue/{_part(ticket_id)}/comment",
                                 query={"maxResults": "100"})  # fmt: skip
        return Ticket(
            id=ticket_id, url=self._url(ticket_id), state=str(status.get("name") or ""),
            is_done=(status.get("statusCategory") or {}).get("key") == "done",
            assignee=str((fields.get("assignee") or {}).get("displayName") or ""),
            comments=[{"id": str(c.get("id")), "text": str(c.get("body") or ""),
                       "author": str((c.get("author") or {}).get("displayName") or "")}
                      for c in comments.get("comments") or []],
        )  # fmt: skip

    def comment(self, ticket_id: str, text: str) -> str:
        made = self.out.send(
            "POST", f"/rest/api/2/issue/{_part(ticket_id)}/comment", {"body": text[:30_000]}
        )
        return str(made.get("id") or "")


class ServiceNow:
    """Comments are in a table of their own, which not every account may read. So they are not
    fetched, and the state of the ticket is."""

    def __init__(self, outside: Outside, desk: Desk) -> None:
        self.out, self.desk = outside, desk
        self._path = f"/api/now/table/{desk.table}"

    def close(self) -> None:
        self.out.close()

    def _url(self, sys_id: str) -> str:
        return f"{self.desk.address.rstrip('/')}/{self.desk.table}.do?sys_id={sys_id}"

    def create(self, title: str, text: str) -> Ticket:
        made = self.out.send("POST", self._path, {"short_description": title[:160], "description": text[:4000]},
                             query={"sysparm_fields": "sys_id,number"})  # fmt: skip
        found = made.get("result") if isinstance(made, dict) else None
        if not isinstance(found, dict) or not found.get("sys_id"):
            raise OutsideError("ServiceNow did not name the ticket.", is_unsure=True)
        return Ticket(id=str(found["sys_id"]), url=self._url(str(found["sys_id"])))

    def read(self, ticket_id: str) -> Ticket:
        found = self.out.send("GET", f"{self._path}/{_part(ticket_id)}", query={
            "sysparm_fields": "sys_id,number,state,active,assigned_to", "sysparm_display_value": "true",
            "sysparm_exclude_reference_link": "true"})["result"]  # fmt: skip
        return Ticket(id=ticket_id, url=self._url(ticket_id), state=str(found.get("state") or ""),
                      is_done=str(found.get("active")).lower() == "false",
                      assignee=str(found.get("assigned_to") or ""))  # fmt: skip

    def comment(self, ticket_id: str, text: str) -> str:
        self.out.send("PATCH", f"{self._path}/{_part(ticket_id)}", {"work_notes": text[:4000]},
                      query={"sysparm_fields": "sys_id"})  # fmt: skip
        return ""


def _part(value: str) -> str:
    """A part of an address. An id of a desk has no other characters."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value):
        raise BadRequestError("This is not the number of a ticket.")
    return value


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:32]


class DeskService:
    def __init__(
        self, pg: Postgres, cases: CaseService, credentials: CredentialService, public_url: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:  # fmt: skip
        self.pg, self.cases, self.credentials, self.public_url = pg, cases, credentials, public_url
        self.desks = Store(pg, "desk", Desk, "service desk")
        self._transport = transport

    def open(self, desk: Desk) -> Client:
        secret = self.credentials.value(desk.credential)
        if not secret:
            raise BadRequestError(f"There is no credential named {desk.credential}.")
        headers = {} if desk.username else {"Authorization": f"Bearer {secret}"}
        name = "Jira" if desk.kind == "jira" else "ServiceNow"
        outside = Outside(name, desk.address, headers, transport=self._transport,
                          auth=(desk.username, secret) if desk.username else None)  # fmt: skip
        return Jira(outside, desk) if desk.kind == "jira" else ServiceNow(outside, desk)

    def check(self, desk: Desk) -> None:
        check_address(desk.address)

    # --- links ---

    def links(self, case_id: UUID) -> list[dict[str, Any]]:
        self.cases.get(case_id)
        return [dict(r) for r in self.pg.all(
            "SELECT id, desk, external_id, external_url, status, seen, conflict, problem, created_by, "
            "created_at, synced_at FROM ticket_links WHERE case_id = %s ORDER BY created_at", [case_id])]  # fmt: skip

    def link(self, case_id: UUID, desk: str, actor: str, external_id: str = "") -> dict[str, Any]:
        """Asks for a ticket, or names one that exists. The detector does the work."""
        self.cases.get(case_id)
        found = self.desks.named(desk)
        if found is None or not found.data.is_enabled:
            raise BadRequestError("This service desk does not exist, or it is turned off.")
        row = self.pg.one(
            "INSERT INTO ticket_links (case_id, desk, external_id, status, created_by) VALUES "
            "(%s, %s, %s, %s, %s) ON CONFLICT (tenant, case_id, desk) DO NOTHING RETURNING id",
            [case_id, found.name, _part(external_id) if external_id else "",
             "linked" if external_id else "new", actor])  # fmt: skip
        if row is None:
            raise ConflictError("This case has a ticket there already.")
        self.cases.record(case_id, "ticket", actor, f"Ticket in {found.name} {external_id}".strip())
        return dict(row)

    def settle(
        self, link_id: UUID, actor: str, *, external_id: str = "", seen: bool = False
    ) -> None:
        """After a doubt: the number of the ticket that was made, or "try again". After a conflict:
        somebody looked at it."""
        row = self.pg.one(
            "SELECT case_id, status FROM ticket_links WHERE id = %s FOR UPDATE", [link_id]
        )
        if row is None:
            raise NotFoundError("This link does not exist.")
        if seen and row["status"] == "conflict":
            self.pg.run(
                "UPDATE ticket_links SET status = 'linked', conflict = NULL WHERE id = %s",
                [link_id],
            )
        elif row["status"] in ("unsure", "failed"):
            self.pg.run(
                "UPDATE ticket_links SET external_id = %s, status = %s, problem = '', attempts = 0, "
                "next_try = now() WHERE id = %s",
                [_part(external_id) if external_id else "", "linked" if external_id else "new", link_id])  # fmt: skip
        else:
            raise ConflictError("There is nothing to decide about this link.")
        self.cases.record(row["case_id"], "ticket", actor, "Checked the ticket by hand")

    def sync(self) -> int:
        """Every link whose time has come. A failure waits longer each time."""
        rows = self.pg.all(
            "SELECT * FROM ticket_links WHERE status IN ('new', 'linked', 'conflict') AND next_try <= now() "
            "ORDER BY next_try LIMIT 100")  # fmt: skip
        desks = {r.name: r.data for r in self.desks.all()}
        for row in rows:
            desk = desks.get(row["desk"])
            if desk is None or not desk.is_enabled:
                continue
            try:
                client = self.open(desk)
            except AppError as exc:
                self._failed(row, exc)
                continue
            try:
                self._sync(row, desk, client)
            except AppError as exc:
                self._failed(row, exc)
            finally:
                client.close()
        return len(rows)

    def _failed(self, row: dict[str, Any], exc: AppError) -> None:
        tries = row["attempts"] + 1
        unsure = bool(getattr(exc, "is_unsure", False)) and not row["external_id"]
        wait = max(getattr(exc, "wait", 0), min(60 * 2**tries, 6 * 3600))
        status = "unsure" if unsure else "failed" if tries >= MAX_TRIES else row["status"]
        self.pg.run(
            "UPDATE ticket_links SET attempts = %s, next_try = now() + make_interval(secs => %s), "
            "problem = %s, status = %s WHERE id = %s", [tries, wait, exc.message, status, row["id"]])  # fmt: skip
        logger.warning("desk_sync_failed", extra={"desk": row["desk"], "error": exc.message})

    def _sync(self, row: dict[str, Any], desk: Desk, client: Client) -> None:
        case = self.cases.get(row["case_id"])
        if not row["external_id"]:
            made = client.create(self._title(case, desk), self._text(case))
            self.pg.run(
                "UPDATE ticket_links SET external_id = %s, external_url = %s, status = 'linked', "
                "attempts = 0, problem = '' WHERE id = %s", [made.id, made.url, row["id"]])  # fmt: skip
            self.cases.record(
                case.id, "ticket", "platform", f"Ticket {made.id} was made in {row['desk']}"
            )
            row = {**row, "external_id": made.id}
        sent: list[str] = list((row["seen"] or {}).get("own", []))
        last = row["last_note"]
        for note in self.pg.all(
            "SELECT id, actor, text FROM case_activity WHERE case_id = %s AND id > %s AND kind = 'note' "
            "AND (data->>'for_desk')::boolean IS TRUE ORDER BY id LIMIT 50", [case.id, last],
        ):  # fmt: skip
            # The place is stored after each note, so a failure later does not send it twice.
            comment = client.comment(
                row["external_id"], f"{note['text']}\n(OriSOC, {note['actor']})"
            )
            sent += [comment] if comment else []
            self.pg.run("UPDATE ticket_links SET last_note = %s, seen = seen || %s WHERE id = %s",
                        [note["id"], Jsonb({"own": sent[-500:]}), row["id"]])  # fmt: skip
        self._read_back(row, case, client.read(row["external_id"]), set(sent))

    def _read_back(self, row: dict[str, Any], case: Case, ticket: Ticket, own: set[str]) -> None:
        before = row["seen"] or {}
        known = set(before.get("comments", []))
        for comment in ticket.comments:
            if comment["id"] not in known | own:
                self.cases.record(case.id, "ticket", f"{row['desk']}: {comment['author'] or 'somebody'}"[:254],
                                  comment["text"][:10_000], {
                                      "ticket": ticket.id, "comment": comment["id"]})  # fmt: skip
        state = {"state": ticket.state, "assignee": ticket.assignee, "is_done": ticket.is_done}
        if before.get("state") is not None and _hash(state) != row["seen_hash"]:
            self.cases.record(case.id, "ticket", "platform",
                              f"Ticket {ticket.id}: {ticket.state}, {ticket.assignee or 'nobody'}")  # fmt: skip
        differs = ticket.is_done != (case.status == "closed")
        was_told = row["status"] == "conflict" or before.get("differs") is True
        conflict = {
            "ticket": ticket.state,
            "case": case.status,
            "since": datetime.now(UTC).isoformat(),
        }
        self.pg.run(
            "UPDATE ticket_links SET seen = seen || %s, seen_hash = %s, external_url = %s, synced_at = now(), "
            "attempts = 0, problem = '', next_try = %s, status = %s, conflict = %s WHERE id = %s",
            [Jsonb({**state, "comments": [c["id"] for c in ticket.comments], "differs": differs}), _hash(state),
             ticket.url, datetime.now(UTC) + timedelta(minutes=2),
             "conflict" if differs and (not was_told or row["status"] == "conflict") else "linked",
             Jsonb(row["conflict"] or conflict) if differs and (not was_told or row["status"] == "conflict")
             else None, row["id"]])  # fmt: skip

    def _title(self, case: Case, desk: Desk) -> str:
        return f"Security case #{case.number}" + (f": {case.title}" if desk.send_title else "")

    def _text(self, case: Case) -> str:
        """Enough to find the case. Evidence stays in OriSOC, where the rights for it are."""
        link = f"{self.public_url.rstrip('/')}/cases/{case.id}"
        return f"Severity: {case.severity}\nOpened: {case.created_at:%Y-%m-%d %H:%M} UTC\n{link}"
