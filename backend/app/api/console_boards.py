"""Boards that people build, share and take with them."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends

from app.api.deps import Context, require
from app.core.errors import AppError
from app.reporting.datasets import Period
from app.reporting.metrics import measure
from app.services.store import Change, Record
from app.siem.console_boards import (
    Board,
    BoardInput,
    ConsoleBoards,
    Personal,
    Question,
    Sharing,
    answer,
)

router = APIRouter(prefix="/console-boards", tags=["boards"])
Reader = Annotated[Context, Depends(require("dashboards:read"))]
Writer = Annotated[Context, Depends(require("views:write"))]
Publisher = Annotated[Context, Depends(require("boards:publish"))]


def _boards(context: Context) -> ConsoleBoards:
    return ConsoleBoards(context.services.pg)


def _who(context: Context) -> tuple[str, str]:
    return context.user.email, context.user.role


@router.get("")
def boards(context: Reader) -> dict[str, Any]:
    """The boards that this person may open, the one to begin with, and boards to copy."""
    return _boards(context).all(*_who(context))


@router.post("", status_code=201)
def create(context: Writer, data: BoardInput) -> Record[Board]:
    made = _boards(context).create(data, context.user.email)
    context.audit("board.create", resource=data.title, widgets=len(data.widgets))
    return made


@router.post("/data")
def data(context: Reader, question: Question) -> dict[str, Any]:
    """The answer for one widget, with the rights of the person who looks at it."""
    customers = None
    if question.widget.type == "customers" and "tenants:manage" in context.permissions:

        def customers(moment: Period) -> list[list[Any]]:
            rows: list[list[Any]] = []
            for tenant in context.services.platform.tenants.by_slug().values():
                services = (
                    context.services.platform.services(tenant.slug)
                    if tenant.status == "active"
                    else None
                )
                if services is None or not (
                    tenant.slug == context.tenant or services.usage.may_look(context.user.email)
                ):
                    rows.append(
                        [
                            tenant.name,
                            "not allowed" if services else tenant.status,
                            None,
                            None,
                            None,
                        ]
                    )
                    continue
                values: list[float | None] = []
                for name in ("alerts_open", "cases_open", "source_coverage"):
                    try:
                        values.append(measure(name, services, moment, context.permissions).value)
                    except AppError:
                        values.append(None)
                rows.append([tenant.name, "active", *values])
            return rows

    return answer(question, context.services, context.permissions, customers)


@router.post("/import", status_code=201)
def take_in(context: Writer, content: dict[str, Any]) -> Record[Board]:
    made = _boards(context).take_in(content, context.user.email)
    context.audit("board.import", resource=made.data.title, widgets=len(made.data.widgets))
    return made


@router.put("/personal")
def save_personal(context: Reader, data: Personal) -> Personal:
    """Favorites and the board that the console begins with."""
    return _boards(context).save_personal(context.user.email, data)


@router.get("/drafts/{board}")
def draft(context: Writer, board: str) -> dict[str, Any] | None:
    return _boards(context).draft(context.user.email, board)


@router.put("/drafts/{board}", status_code=204)
def save_draft(context: Writer, board: str, data: BoardInput) -> None:
    """What somebody is working on. Nobody else sees it, and it changes nothing."""
    _boards(context).save_draft(context.user.email, board, data)


@router.delete("/drafts/{board}", status_code=204)
def drop_draft(context: Writer, board: str) -> None:
    _boards(context).drop_draft(context.user.email, board)


@router.get("/{record_id}")
def board(context: Reader, record_id: UUID) -> dict[str, Any]:
    return _boards(context).get(record_id, *_who(context))


@router.put("/{record_id}")
def update(context: Writer, record_id: UUID, data: BoardInput) -> Record[Board]:
    made = _boards(context).update(
        record_id, data, *_who(context), may_publish="boards:publish" in context.permissions
    )
    context.audit("board.update", resource=data.title, version=made.version)
    return made


@router.delete("/{record_id}", status_code=204)
def delete(context: Writer, record_id: UUID) -> None:
    context.audit("board.delete", resource=_boards(context).delete(record_id, *_who(context)))


@router.get("/{record_id}/history")
def history(context: Reader, record_id: UUID) -> list[Change]:
    return _boards(context).history(record_id, *_who(context))


@router.post("/{record_id}/restore/{version}")
def restore(context: Writer, record_id: UUID, version: int) -> Record[Board]:
    made = _boards(context).restore(
        record_id, version, *_who(context), may_publish="boards:publish" in context.permissions
    )
    context.audit("board.update", resource=made.data.title, restored=version)
    return made


@router.put("/{record_id}/sharing")
def share(context: Writer, record_id: UUID, data: Sharing) -> Record[Board]:
    roles = {r.name for r in context.services.roles.all()}
    people = {u.email.lower() for u in context.services.platform.users.all(context.tenant)}
    made = _boards(context).share(
        record_id,
        data,
        *_who(context),
        lambda who: who in people or who.removeprefix("role:") in roles,
    )
    context.audit(
        "board.share", resource=made.data.title, shares=[s.model_dump() for s in data.shares]
    )
    return made


@router.post("/{record_id}/approve")
def approve(context: Publisher, record_id: UUID) -> Record[Board]:
    found = _boards(context).store.get(record_id)
    made = _boards(context).approve(
        record_id, context.user.email, is_same=context.is_same(found.data.owner)
    )
    context.audit("board.approve", resource=made.data.title)
    return made


@router.get("/{record_id}/export")
def export(context: Writer, record_id: UUID) -> dict[str, Any]:
    made = _boards(context).give_out(record_id, *_who(context))
    context.audit("board.export", resource=made["board"]["title"])
    return made
