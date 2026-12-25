from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Context, require
from app.core.tenants import Tenant, TenantInput, TenantUpdate
from app.services.audit import AuditPage
from app.services.roles import CustomRole, RoleInfo, RoleInput
from app.services.users import User, UserCreate, UserUpdate

router = APIRouter(tags=["administration"])
UserAdmin = Annotated[Context, Depends(require("users:manage"))]


@router.get("/users")
def list_users(context: UserAdmin) -> list[User]:
    return context.services.users.all(context.tenant)


@router.post("/users", status_code=201)
def create_user(context: UserAdmin, data: UserCreate) -> User:
    user = context.services.users.create(data, context.tenant, context.permissions)
    context.audit("user.create", resource=user.email, role=user.role)
    return user


@router.patch("/users/{user_id}")
def update_user(context: UserAdmin, user_id: UUID, data: UserUpdate) -> User:
    user = context.services.users.update(user_id, data, context.tenant, context.permissions)
    changed = data.model_dump(exclude_none=True, exclude={"password"})
    context.audit("user.update", resource=user.email, changed=changed,
                  password_changed=data.password is not None)  # fmt: skip
    return user


@router.get("/roles")
def list_roles(context: UserAdmin) -> list[RoleInfo]:
    return context.services.roles.all()


@router.put("/roles/{name}")
def save_role(context: UserAdmin, name: str, data: RoleInput) -> CustomRole:
    role = context.services.roles.save(name, data, context.user.email, context.permissions)
    context.services.platform.roles_changed()
    context.audit("role.save", resource=name, permissions=sorted(role.permissions))
    return role


@router.delete("/roles/{name}", status_code=204)
def delete_role(context: UserAdmin, name: str) -> None:
    used = [u.email for u in context.services.users.all(context.tenant) if u.role == name]
    context.services.roles.delete(name, used)
    context.services.platform.roles_changed()
    context.audit("role.delete", resource=name)


PlatformAdmin = Annotated[Context, Depends(require("tenants:manage"))]


@router.get("/tenants")
def list_tenants(context: PlatformAdmin) -> list[Tenant]:
    return list(context.services.platform.tenants.by_slug(fresh=True).values())


@router.post("/tenants", status_code=201)
def register_tenant(context: PlatformAdmin, data: TenantInput) -> Tenant:
    """The tenant is pending until the migration job has created its databases."""
    tenant = context.services.platform.tenants.register(data, context.user.email)
    context.audit("tenant.register", resource=tenant.slug, eps_limit=tenant.eps_limit)
    return tenant


@router.put("/tenants/{slug}")
def update_tenant(context: PlatformAdmin, slug: str, data: TenantUpdate) -> Tenant:
    tenant = context.services.platform.tenants.update(slug, data, context.user.email)
    context.audit("tenant.update", resource=slug, **data.model_dump())
    return tenant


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
