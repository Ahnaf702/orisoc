"""Shared request dependencies: services, the signed-in user, and permission checks."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Request

from app.ai.assistant import AssistantService
from app.ai.providers import create_provider
from app.core.clickhouse import Database
from app.core.config import Settings
from app.core.errors import AuthenticationError, ForbiddenError
from app.services.audit import AuditService, Outcome
from app.services.dashboards import DashboardService
from app.services.event_schemas import SchemaRegistry
from app.services.explorer import ExplorerService
from app.services.ingestion import IngestionService
from app.services.saved_views import SavedViewService
from app.services.users import Permission, User, UserService

COOKIE = "eventscope_session"
CSRF_HEADER = "x-requested-with"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class Services:
    settings: Settings
    db: Database
    users: UserService
    audit: AuditService
    schemas: SchemaRegistry
    ingestion: IngestionService
    dashboards: DashboardService
    explorer: ExplorerService
    views: SavedViewService
    assistant: AssistantService


def build_services(settings: Settings) -> Services:
    db = Database(settings)
    schemas = SchemaRegistry(db)
    return Services(
        settings=settings,
        db=db,
        users=UserService(db, settings),
        audit=AuditService(db),
        schemas=schemas,
        ingestion=IngestionService(db, schemas, settings),
        dashboards=DashboardService(db),
        explorer=ExplorerService(db),
        views=SavedViewService(db),
        assistant=AssistantService(db, create_provider(settings), schemas, settings),
    )


def get_services(request: Request) -> Services:
    services: Services = request.app.state.services
    return services


ServicesDep = Annotated[Services, Depends(get_services)]


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def read_token(request: Request) -> str:
    """A bearer token for scripts, or the HttpOnly cookie for the web app."""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    token = request.cookies.get(COOKIE, "")
    # Other sites cannot add this header without a CORS preflight, which is never granted.
    if token and request.method not in SAFE_METHODS and CSRF_HEADER not in request.headers:
        raise ForbiddenError("The X-Requested-With header is missing.")
    return token


def current_user(request: Request, services: ServicesDep) -> User:
    token = read_token(request)
    if not token:
        raise AuthenticationError("Sign in to continue.")
    user = services.users.authenticate(token)
    request.state.user_id = str(user.id)
    return user


CurrentUser = Annotated[User, Depends(current_user)]


class Context:
    """The signed-in user plus the services, with a shortcut for audit records."""

    def __init__(self, request: Request, services: Services, user: User) -> None:
        self.services = services
        self.user = user
        self.ip = client_ip(request)

    @property
    def is_admin(self) -> bool:
        return self.user.role == "admin"

    def audit(
        self, action: str, resource: str = "", outcome: Outcome = "success", **details: Any
    ) -> None:
        self.services.audit.record(
            action, outcome=outcome, actor_id=str(self.user.id), actor_email=self.user.email,
            actor_role=self.user.role, resource=resource, ip=self.ip, details=details,
        )  # fmt: skip


def require(permission: Permission) -> Callable[..., Context]:
    def dependency(request: Request, services: ServicesDep, user: CurrentUser) -> Context:
        context = Context(request, services, user)
        if permission not in user.permissions:
            context.audit("access.denied", resource=request.url.path, outcome="denied",
                          permission=permission)  # fmt: skip
            raise ForbiddenError("Your role does not allow this.")
        return context

    return dependency
