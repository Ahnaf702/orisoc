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


_LOOK: frozenset[Permission] = frozenset({
    "dashboards:read", "views:write", "soc:read", "reports:read", "logs:read", "alerts:read", "detections:read", "intel:read",
    "sources:read", "cases:read", "assets:read", "behavior:read", "response:read", "compliance:read",
})  # fmt: skip
_WORK: frozenset[Permission] = _LOOK | {
    "alerts:write",
    "cases:write",
    "events:read",
    "assistant:use",
    "mcp:use",
}
# Roles of a SOC as a start. A tenant copies the ones that it needs and changes them. Scopes for sources and
# fields, compartments for cases and the rights of a board are separate: see docs/ACCESS_MATRIX.md.
TEMPLATES: dict[str, tuple[str, frozenset[Permission]]] = {
    "platform-administrator": ("Runs OriSOC: sources, accounts and settings. Sees no case.", frozenset({
        "soc:read", "sources:read", "sources:write", "schemas:read", "schemas:write", "users:manage", "ai:manage", "audit:read",
        "reports:read", "logs:read"})),
    "tenant-administrator": ("Accounts and settings of one tenant.", frozenset({
        "soc:read", "users:manage", "audit:read", "reports:read", "sources:read", "compliance:read"})),
    "soc-manager": ("Leads the SOC and answers for its reports.", _WORK | {
        "assets:write", "exports:read", "reports:write", "reports:author", "reports:share", "boards:publish", "response:request",
        "compliance:write"}),
    "analyst-l1": ("Looks at alerts first.", _WORK),
    "analyst-l2": ("Investigates and asks for actions.", _WORK | {"assets:write", "exports:read", "response:request"}),
    "analyst-l3": ("Leads difficult cases and improves the detection.", _WORK | {
        "assets:write", "exports:read", "response:request", "intel:write"}),
    "threat-hunter": ("Looks for what no rule found.", _WORK | {"exports:read", "intel:write"}),
    "detection-engineer": ("Writes and tests rules. Another person approves proposals.", _LOOK | {
        "detections:write", "schemas:read", "schemas:write", "assistant:use", "mcp:use"}),
    "responder": ("Asks for actions and works with playbooks.", _WORK | {"response:request"}),
    "response-approver": ("Approves actions that others ask for.", _LOOK | {"response:approve"}),
    "internal-auditor": ("Audits, and changes nothing that is audited.", frozenset({
        "reports:read", "compliance:read", "audit:read", "audit:evidence", "audits:read", "audits:write"})),
    "compliance-officer": ("Obligations, controls and duties to authorities.", frozenset({
        "soc:read", "reports:read", "reports:write", "reports:author", "reports:share", "cases:read", "compliance:read",
        "compliance:write", "audits:read"})),
    "compliance-approver": ("Approves obligations, exceptions and reports of others.", frozenset({
        "reports:read", "compliance:read", "compliance:approve", "reports:approve", "audits:read"})),
    "fraud-and-aml": ("Restricted referrals about payments and people.", frozenset({
        "reports:read", "cases:read", "compliance:read", "restricted:read"})),
    "executive": ("Reads reports and dashboards.", frozenset({"dashboards:read", "soc:read", "reports:read", "compliance:read"})),
    "customer": ("A customer of a provider: reports and the portal.", frozenset({"reports:read"})),
    "automation": ("For tokens of programs that send events and read alerts.", frozenset({"ingest:write", "alerts:read", "mcp:use"})),
}  # fmt: skip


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
        if not set(role.permissions) - {"restricted:read"} <= granted_by:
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
