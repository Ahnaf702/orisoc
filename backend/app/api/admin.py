from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.api.deps import Context, require
from app.core.errors import NotFoundError
from app.core.tenants import Tenant, TenantInput, TenantUpdate
from app.services.audit import AuditPage
from app.services.roles import TEMPLATES, CustomRole, RoleInfo, RoleInput
from app.services.sign_in import ApiToken, AuthPolicy, AuthPolicyInput, TokenInput
from app.services.users import User, UserCreate, UserUpdate

router = APIRouter(tags=["administration"])
UserAdmin = Annotated[Context, Depends(require("users:manage"))]
UserChange = Annotated[Context, Depends(require("users:manage", proof=True))]


@router.get("/users")
def list_users(context: UserAdmin) -> list[User]:
    return context.services.users.all(context.tenant)


@router.post("/users", status_code=201)
def create_user(context: UserChange, data: UserCreate) -> User:
    user = context.services.users.create(data, context.tenant, context.permissions)
    context.audit("user.create", resource=user.email, role=user.role)
    return user


@router.patch("/users/{user_id}")
def update_user(context: UserChange, user_id: UUID, data: UserUpdate) -> User:
    user = context.services.users.update(user_id, data, context.tenant, context.permissions)
    changed = data.model_dump(exclude_none=True, exclude={"password"})
    context.audit("user.update", resource=user.email, changed=changed,
                  password_changed=data.password is not None)  # fmt: skip
    return user


@router.get("/roles")
def list_roles(context: UserAdmin) -> list[RoleInfo]:
    return context.services.roles.all()


@router.get("/roles/templates")
def role_templates(context: UserAdmin) -> list[dict[str, Any]]:
    """Ready sets of rights to begin a role with. They are copied, so a later change is yours."""
    return [{"name": name, "description": text, "permissions": sorted(rights)}
            for name, (text, rights) in TEMPLATES.items()]  # fmt: skip


@router.put("/roles/{name}")
def save_role(context: UserChange, name: str, data: RoleInput) -> CustomRole:
    role = context.services.roles.save(name, data, context.user.email, context.permissions)
    context.services.platform.roles_changed()
    context.audit("role.save", resource=name, permissions=sorted(role.permissions))
    return role


@router.delete("/roles/{name}", status_code=204)
def delete_role(context: UserChange, name: str) -> None:
    used = [u.email for u in context.services.users.all(context.tenant) if u.role == name]
    context.services.roles.delete(name, used)
    context.services.platform.roles_changed()
    context.audit("role.delete", resource=name)


def _own(context: Context, user_id: UUID) -> User:
    user = context.services.users.by_id(user_id)
    if user.tenant != context.tenant:
        raise NotFoundError("This user does not exist.")
    return user.public()


@router.get("/users/{user_id}/sign-in")
def user_sign_in(context: UserAdmin, user_id: UUID) -> dict[str, Any]:
    """Second factor, identities and open sessions of an account."""
    platform, user = context.services.platform, _own(context, user_id)
    return {
        "second_factor": platform.factors.state(user.tenant, user.id),
        "identities": platform.sso.identities(user.tenant, user.id),
        "sessions": platform.sign_in.sessions(user.tenant, user.id),
    }


@router.delete("/users/{user_id}/second-factor", status_code=204)
def reset_second_factor(context: UserChange, user_id: UUID) -> None:
    """For somebody who lost the phone and the recovery codes. Ends the sessions as well."""
    platform, user = context.services.platform, _own(context, user_id)
    removed = platform.factors.remove(user.tenant, user.id)
    platform.sign_in.end(user.tenant, user.id)
    context.audit("user.second_factor_reset", resource=user.email, removed=removed)


@router.delete("/users/{user_id}/identities", status_code=204)
def unlink_identities(context: UserChange, user_id: UUID) -> None:
    platform, user = context.services.platform, _own(context, user_id)
    count = platform.sso.unlink(user.tenant, user.id)
    platform.sign_in.end(user.tenant, user.id)
    context.audit("user.identity_removed", resource=user.email, count=count)


@router.delete("/users/{user_id}/sessions", status_code=204)
def end_sessions(context: UserChange, user_id: UUID) -> None:
    user = _own(context, user_id)
    count = context.services.platform.sign_in.end(user.tenant, user.id)
    context.audit("user.sessions_ended", resource=user.email, count=count)


@router.get("/auth-policy")
def read_auth_policy(context: UserAdmin) -> AuthPolicy:
    return context.services.platform.sign_in.policy(context.tenant, fresh=True)


@router.put("/auth-policy")
def save_auth_policy(context: UserChange, data: AuthPolicyInput) -> AuthPolicy:
    saved = context.services.platform.sign_in.save_policy(context.tenant, data, context.user.email)
    context.audit("auth.policy", **data.model_dump())
    return saved


class NewToken(BaseModel):
    token: ApiToken
    value: str  # shown once


@router.get("/api-tokens")
def list_tokens(context: UserAdmin) -> list[ApiToken]:
    return context.services.platform.sign_in.tokens(context.tenant)


@router.post("/api-tokens", status_code=201)
def create_token(context: UserChange, data: TokenInput) -> NewToken:
    token, value = context.services.platform.sign_in.create_token(
        context.tenant, data, context.user, context.permissions
    )
    context.audit("token.create", resource=token.name, permissions=token.permissions,
                  expires_at=token.expires_at.isoformat())  # fmt: skip
    return NewToken(token=token, value=value)


@router.delete("/api-tokens/{token_id}", status_code=204)
def revoke_token(context: UserAdmin, token_id: UUID) -> None:
    name = context.services.platform.sign_in.revoke_token(context.tenant, token_id)
    context.audit("token.revoke", resource=name)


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
