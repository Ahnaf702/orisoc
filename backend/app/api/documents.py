"""Runbooks and other knowledge of the organization."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.services.documents import Document, DocumentInput, Found

router = APIRouter(prefix="/documents", tags=["knowledge"])
Reader = Annotated[Context, Depends(require("cases:read"))]
Writer = Annotated[Context, Depends(require("cases:write"))]


@router.get("")
def list_documents(context: Reader) -> list[Document]:
    return context.services.documents.all(context.permissions)


@router.get("/search")
def search_documents(
    context: Reader, q: Annotated[str, Query(min_length=2, max_length=500)]
) -> list[Found]:
    """What the assistant finds for the same words: approved and valid documents only."""
    return context.services.documents.search(q, context.permissions)


@router.get("/{document_id}")
def read_document(context: Reader, document_id: UUID) -> Document:
    return context.services.documents.get(document_id, context.permissions)


@router.post("", status_code=201)
def create_document(context: Writer, data: DocumentInput) -> Document:
    made = context.services.documents.create(data, context.user.email, context.permissions)
    context.audit("document.create", resource=made.title, id=str(made.id))
    return made


@router.put("/{document_id}")
def update_document(context: Writer, document_id: UUID, data: DocumentInput) -> Document:
    """Makes a new revision. It is a draft until somebody else approves it."""
    made = context.services.documents.update(
        document_id, data, context.user.email, context.permissions
    )
    context.audit("document.update", resource=made.title, revision=made.revision)
    return made


@router.post("/{document_id}/approve")
def approve_document(context: Writer, document_id: UUID) -> Document:
    made = context.services.documents.approve(document_id, context.user.email, context.permissions)
    context.audit("document.approve", resource=made.title, revision=made.revision)
    return made


@router.post("/{document_id}/withdraw")
def withdraw_document(context: Writer, document_id: UUID) -> Document:
    made = context.services.documents.withdraw(document_id, context.permissions)
    context.audit("document.withdraw", resource=made.title, revision=made.revision)
    return made
