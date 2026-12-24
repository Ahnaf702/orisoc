from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.services.audit import AuditPage
from app.services.users import User, UserCreate, UserUpdate

router = APIRouter(tags=["administration"])
UserAdmin = Annotated[Context, Depends(require("users:manage"))]


@router.get("/users")
def list_users(context: UserAdmin) -> list[User]:
    return context.services.users.all()


@router.post("/users", status_code=201)
def create_user(context: UserAdmin, data: UserCreate) -> User:
    user = context.services.users.create(data)
    context.audit("user.create", resource=user.email, role=user.role)
    return user


@router.patch("/users/{user_id}")
def update_user(context: UserAdmin, user_id: UUID, data: UserUpdate) -> User:
    user = context.services.users.update(user_id, data)
    changed = data.model_dump(exclude_none=True, exclude={"password"})
    context.audit("user.update", resource=user.email, changed=changed,
                  password_changed=data.password is not None)  # fmt: skip
    return user


@router.get("/audit")
def audit_log(
    context: Annotated[Context, Depends(require("audit:read"))],
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    action: Annotated[str, Query(max_length=100)] = "",
    actor: Annotated[str, Query(max_length=254)] = "",
    outcome: Literal["", "success", "denied", "failure"] = "",
) -> AuditPage:
    return context.services.audit.page(
        page=page, page_size=page_size, action=action, actor=actor, outcome=outcome
    )
