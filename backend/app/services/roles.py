"""Roles that a tenant defines for itself, next to the three that always exist."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.postgres import Postgres
from app.services.users import PERMISSIONS, ROLE_PERMISSIONS, Permission

RoleName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{1,39}$")]


class RoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field(default="", max_length=200)
    permissions: list[Permission] = Field(min_length=1)


class CustomRole(RoleInput):
    name: RoleName


class RoleInfo(CustomRole):
    is_builtin: bool


class RoleService:
    def __init__(self, pg: Postgres) -> None:
        self.pg = pg

    def permissions(self) -> dict[str, frozenset[Permission]]:
        rows = self.pg.all("SELECT name, permissions FROM roles")
        # A permission that a later version removed is ignored.
        return {r["name"]: frozenset(r["permissions"]) & frozenset(PERMISSIONS) for r in rows}

    def all(self) -> list[RoleInfo]:
        builtin = [
            RoleInfo(name=name, permissions=sorted(granted), is_builtin=True)
            for name, granted in ROLE_PERMISSIONS.items()
        ]
        rows = self.pg.all("SELECT name, description, permissions FROM roles ORDER BY name")
        return builtin + [
            RoleInfo(**{**r, "permissions": [p for p in r["permissions"] if p in PERMISSIONS]},
                     is_builtin=False)
            for r in rows
        ]  # fmt: skip

    def save(
        self, name: str, data: RoleInput, actor: str, granted_by: frozenset[Permission]
    ) -> CustomRole:
        role = _checked(name, data)
        if "tenants:manage" in role.permissions:
            raise BadRequestError("Managing tenants belongs to the first tenant's administrators.")
        if not set(role.permissions) <= granted_by:
            raise ForbiddenError("A role cannot have more rights than you have.")
        self.pg.run(
            "INSERT INTO roles (name, description, permissions, updated_by) "
            "VALUES (%(name)s, %(description)s, %(permissions)s, %(actor)s) "
            "ON CONFLICT (tenant, name) DO UPDATE SET description = excluded.description, "
            "permissions = excluded.permissions, updated_by = excluded.updated_by, "
            "updated_at = now()",
            {**role.model_dump(), "actor": actor},
        )
        return role

    def delete(self, name: str, used_by: list[str]) -> None:
        if used_by:
            raise ConflictError(f"This role is used by {', '.join(used_by[:5])}.")
        if not self.pg.run("DELETE FROM roles WHERE name = %s", [name]):
            raise NotFoundError("This role does not exist.")


def _checked(name: str, data: RoleInput) -> CustomRole:
    if name in ROLE_PERMISSIONS:
        raise ConflictError("The built-in roles cannot be changed.")
    try:
        return CustomRole(name=name, **data.model_dump())
    except ValueError as exc:
        raise BadRequestError("Use small letters, digits, - and _ in the name.") from exc
