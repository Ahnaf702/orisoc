"""Runbooks, procedures, policies and lessons of a tenant. The assistant searches them, but only
approved ones, only in time, and only those that the asking person may read."""

from collections.abc import Collection
from datetime import date, datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.errors import ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.users import Permission

Kind = Literal["runbook", "procedure", "policy", "lesson"]


class DocumentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=200)]
    kind: Kind = "runbook"
    body: str = Field(min_length=1, max_length=100_000)
    owner: str = Field(default="", max_length=254)
    # The right that somebody needs to read this.
    needs: Permission = "cases:read"
    valid_until: date | None = None


class Document(DocumentInput):
    id: UUID
    revision: int
    status: Literal["draft", "approved", "withdrawn"]
    approved_by: str
    updated_by: str
    updated_at: datetime


class Found(BaseModel):
    id: UUID
    title: str
    kind: Kind
    revision: int
    needs: str
    owner: str
    text: str  # the parts that fit
    updated_at: datetime


_COLUMNS = ("id, title, kind, body, owner, needs, revision, status, approved_by, valid_until, "
            "updated_by, updated_at")  # fmt: skip


class DocumentService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    def all(self, permissions: Collection[str]) -> list[Document]:
        rows = self.pg.all(
            f"SELECT {_COLUMNS} FROM documents WHERE needs = ANY(%s) ORDER BY title",
            [list(permissions)],
        )
        return [Document(**r) for r in rows]

    def get(self, document_id: UUID, permissions: Collection[str]) -> Document:
        row = self.pg.one(f"SELECT {_COLUMNS} FROM documents WHERE id = %s", [document_id])
        # The same answer for a missing one, so that nobody learns what exists.
        if row is None or row["needs"] not in permissions:
            raise NotFoundError("This document does not exist.")
        return Document(**row)

    def create(self, data: DocumentInput, actor: str, permissions: Collection[str]) -> Document:
        self._check_reader(data.needs, permissions)
        row = self.pg.one(
            "INSERT INTO documents (title, kind, body, owner, needs, valid_until, updated_by) "
            "VALUES (%(title)s, %(kind)s, %(body)s, %(owner)s, %(needs)s, %(valid_until)s, "
            f"%(actor)s) ON CONFLICT (tenant, title) DO NOTHING RETURNING {_COLUMNS}",
            {**data.model_dump(), "owner": data.owner or actor, "actor": actor},
        )
        if row is None:
            raise ConflictError("A document with this title exists.")
        return Document(**row)

    def update(
        self, document_id: UUID, data: DocumentInput, actor: str, permissions: Collection[str]
    ) -> Document:
        """A new revision, which is a draft until somebody else has approved it."""
        self.get(document_id, permissions)
        self._check_reader(data.needs, permissions)
        row = self.pg.one(
            "UPDATE documents SET title = %(title)s, kind = %(kind)s, body = %(body)s, "
            "owner = %(owner)s, needs = %(needs)s, valid_until = %(valid_until)s, "
            "revision = revision + 1, status = 'draft', approved_by = '', "
            f"updated_by = %(actor)s, updated_at = now() WHERE id = %(id)s RETURNING {_COLUMNS}",
            {**data.model_dump(), "owner": data.owner or actor, "actor": actor, "id": document_id},
        )
        if row is None:
            raise NotFoundError("This document does not exist.")
        return Document(**row)

    def approve(self, document_id: UUID, actor: str, permissions: Collection[str]) -> Document:
        found = self.get(document_id, permissions)
        if found.updated_by == actor:
            raise ForbiddenError("Somebody other than the author has to approve a document.")
        return self._set(found, "approved", actor)

    def withdraw(self, document_id: UUID, permissions: Collection[str]) -> Document:
        return self._set(self.get(document_id, permissions), "withdrawn", "")

    def _set(self, found: Document, status: str, approved_by: str) -> Document:
        row = self.pg.one(
            "UPDATE documents SET status = %s, approved_by = %s WHERE id = %s AND revision = %s "
            f"RETURNING {_COLUMNS}",
            [status, approved_by, found.id, found.revision],
        )
        if row is None:
            raise ConflictError("Somebody changed the document. Read it again.")
        return Document(**row)

    def search(self, words: str, permissions: Collection[str], limit: int = 5) -> list[Found]:
        """Any of the words is enough, and more of them come first."""
        rows = self.pg.all(
            "WITH q AS (SELECT replace(plainto_tsquery('english', %(words)s)::text, '&', '|')"
            "::tsquery AS any) "
            "SELECT id, title, kind, revision, needs, owner, updated_at, "
            'ts_headline(\'english\', body, q.any, \'StartSel="", StopSel="", MaxFragments=4, '
            'MaxWords=60, MinWords=25, FragmentDelimiter=" ... "\') AS text '
            "FROM documents, q WHERE search @@ q.any AND status = 'approved' "
            "AND (valid_until IS NULL OR valid_until >= current_date) AND needs = ANY(%(may)s) "
            "ORDER BY ts_rank(search, q.any) DESC, title LIMIT %(limit)s",
            {"words": words[:500], "may": list(permissions), "limit": limit},
        )
        return [Found(**r) for r in rows]

    @staticmethod
    def _check_reader(needs: str, permissions: Collection[str]) -> None:
        if needs not in permissions:
            raise ForbiddenError("You cannot write a document that you may not read.")
