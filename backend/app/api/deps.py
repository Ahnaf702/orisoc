"""Shared request dependencies: services, the signed-in user, and permission checks."""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Header, Request

from app.ai.assistant import AssistantService
from app.ai.gateway import AiGateway
from app.ai.soc.service import SocAssistant
from app.ai.soc.tools import Services as ToolServices
from app.ai.soc.workflows import WorkflowService
from app.compliance.audits import AuditService as AuditWorkService
from app.compliance.duties import DutyService
from app.compliance.findings import FindingService
from app.compliance.measure import ComplianceService
from app.compliance.seal import SealService
from app.compliance.setup import build_compliance
from app.core.clickhouse import Database
from app.core.config import Settings
from app.core.errors import AuthenticationError, EnrollmentError, ForbiddenError, ProofError
from app.core.postgres import Postgres, open_pool
from app.core.tenants import DEFAULT, RateLimit, TenantService, scoped
from app.mcp.servers import McpServers
from app.services.access import AccessService, ExportService, View, ViewService
from app.services.audit import AuditService, Outcome
from app.services.credentials import CredentialService
from app.services.dashboards import DashboardService
from app.services.directory import DirectoryService
from app.services.documents import DocumentService
from app.services.event_schemas import SchemaRegistry
from app.services.explorer import ExplorerService
from app.services.factors import FactorService
from app.services.ingestion import IngestionService
from app.services.passkeys import PasskeyService
from app.services.roles import RoleService
from app.services.saml import SamlService
from app.services.saved_views import SavedViewService
from app.services.sign_in import SignedIn, SignInService
from app.services.signing import SigningService
from app.services.sso import SsoService
from app.services.users import Permission, User, UserService
from app.siem.alerts import AlertService
from app.siem.assets import AssetService
from app.siem.assurance import AssuranceService
from app.siem.behavior import BehaviorService
from app.siem.boards import BoardService
from app.siem.canary import Canary
from app.siem.cases import CaseService
from app.siem.casework import CaseWork
from app.siem.chains import ChainService
from app.siem.clusters import ClusterService
from app.siem.completeness import CompletenessService
from app.siem.controls import ControlService
from app.siem.delivery import DeliveryService
from app.siem.desks import DeskService
from app.siem.detections import RuleService
from app.siem.drift import DriftService
from app.siem.endpoints import EndpointService
from app.siem.engine import Engine
from app.siem.evidence import EvidencePackages
from app.siem.health import HealthService
from app.siem.holds import ArchiveService, HoldService
from app.siem.hunts import HuntService
from app.siem.integrations import IntegrationService
from app.siem.intel import IntelService
from app.siem.investigation import Investigator
from app.siem.lists import ListService
from app.siem.logs import LogSearchService
from app.siem.netflow_view import NetworkService
from app.siem.notify import Notifier
from app.siem.playbooks import PlaybookService
from app.siem.posture import current
from app.siem.proposals import ProposalService
from app.siem.quality import QualityService
from app.siem.reports import ReportService
from app.siem.response import ResponseService
from app.siem.routing import RoutingService
from app.siem.service_levels import ServiceLevelService
from app.siem.sharing import SharingService
from app.siem.soc import SocService
from app.siem.sources import PipelineRuntime, SourceService, tenant_of_key
from app.siem.summary import AlertSummarizer
from app.siem.travel import TravelService
from app.siem.usage import UsageService
from app.siem.vulnerabilities import VulnerabilityService

COOKIE = "orisoc_session"
CSRF_HEADER = "x-requested-with"
MAX_VIEWS = 50
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class Services:
    """Everything for one tenant. Its database accounts cannot read another tenant."""

    tenant: str
    platform: "Platform"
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
    alerts: AlertService
    rules: RuleService
    engine: Engine
    intel: IntelService
    logs: LogSearchService
    soc: SocService
    sources: SourceService
    pipeline: PipelineRuntime
    summarizer: AlertSummarizer
    pg: Postgres
    assets: AssetService
    behavior: BehaviorService
    cases: CaseService
    response: ResponseService
    routing: RoutingService
    hunts: HuntService
    network: NetworkService
    reports: ReportService
    investigator: Investigator
    roles: RoleService
    limiter: RateLimit
    credentials: CredentialService
    ai: AiGateway
    soc_assistant: SocAssistant
    workflows: WorkflowService
    chains: ChainService
    documents: DocumentService
    delivery: DeliveryService
    quality: QualityService
    health: HealthService
    proposals: ProposalService
    vulnerabilities: VulnerabilityService
    service_levels: ServiceLevelService
    controls: ControlService
    packages: EvidencePackages
    canary: Canary
    lists: ListService
    travel: TravelService
    completeness: CompletenessService
    access: AccessService
    sight: ViewService
    exports: ExportService
    signing: SigningService
    holds: HoldService
    archives: ArchiveService
    playbooks: PlaybookService
    work: CaseWork
    desks: DeskService
    endpoints: EndpointService
    assurance: AssuranceService
    boards: BoardService
    sharing: SharingService
    usage: UsageService
    drift: DriftService
    compliance: ComplianceService
    findings: FindingService
    duties: DutyService
    audits: AuditWorkService
    seal: SealService
    mcp: McpServers


class Platform:
    """What the tenants share: the registry, the users and the connections to PostgreSQL."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.control = Database(settings)
        self.pool = open_pool(settings)
        self.tenants = TenantService(self.control)
        self._role_cache: dict[str, tuple[float, dict[str, frozenset[Permission]]]] = {}
        self.users = UserService(self.control, settings, self._custom_roles)
        self.sign_in = SignInService(self.pool, self.users)
        self.factors = FactorService(self.pool, settings.credentials_key)
        self.sso = SsoService(
            self.pool, self.users, self.sign_in, settings.credentials_key, settings.public_url,
            strict=settings.app_env == "production",
        )  # fmt: skip
        self.directory = DirectoryService(
            self.pool, self.sign_in, self.sso, settings.credentials_key,
            strict=settings.app_env == "production",
        )  # fmt: skip
        self.saml = SamlService(self.pool, self.sign_in, self.sso, settings.public_url)
        self.passkeys = PasskeyService(self.pool, self.users, settings.public_url)
        self._services: dict[str, Services] = {}
        self._limited: OrderedDict[tuple[str, View], Services] = OrderedDict()
        # Answers of the assistant, which can take minutes with a slow model.
        self.workers = ThreadPoolExecutor(8, thread_name_prefix="assistant")
        self._lock = threading.Lock()

    def _custom_roles(self, tenant: str) -> dict[str, frozenset[Permission]]:
        cached = self._role_cache.get(tenant)
        if cached and time.monotonic() - cached[0] < 5:
            return cached[1]
        found = RoleService(Postgres(self.pool, tenant)).permissions()
        self._role_cache[tenant] = (time.monotonic(), found)
        return found

    def roles_changed(self) -> None:
        self._role_cache.clear()
        self.users.forget_sessions()
        self.sign_in.forget()

    def services(self, slug: str) -> Services:
        tenant = self.tenants.by_slug().get(slug)
        if tenant is None or tenant.status != "active":
            raise ForbiddenError("This tenant is not active.")
        with self._lock:
            if slug not in self._services:
                self._services[slug] = _build(self, slug)
                self._services[slug].schemas.ensure_builtin()
                self._services[slug].rules.ensure_builtin()
            found = self._services[slug]
        found.limiter.set(tenant.eps_limit)
        return found

    def seen_by(self, slug: str, user: User) -> tuple[Services, View]:
        """The services of a tenant as this person may use them."""
        services = self.services(slug)
        view = services.sight.of(user)
        if view.is_ordinary:
            return services, view
        with self._lock:
            found = self._limited.pop((slug, view), None) or _build(self, slug, view, services)
            self._limited[(slug, view)] = found  # the one that was used last is at the end
            if len(self._limited) > MAX_VIEWS:
                self._limited.popitem(last=False)
        return found, view

    def for_key(self, key: str) -> Services:
        """The tenant that the key of a log source belongs to."""
        slug = tenant_of_key(key)
        tenant = self.tenants.by_slug().get(slug or "")
        if tenant is None or tenant.status != "active":
            raise AuthenticationError("The source key is missing, wrong or turned off.")
        return self.services(tenant.slug)

    def close(self) -> None:
        self.workers.shutdown(wait=False, cancel_futures=True)
        for services in self._services.values():
            services.db.close()
        self.control.close()
        self.pool.close()


def build_services(settings: Settings, tenant: str = DEFAULT) -> Services:
    return Platform(settings).services(tenant)


def _build(
    platform: Platform, tenant: str, view: View | None = None, base: Services | None = None
) -> Services:
    """`view` limits what the services read, and `base` are those without a limit."""
    view = view or View()
    settings = scoped(platform.settings, tenant)
    db = Database(settings)
    if view.limits_logs:
        db = db.only(view.sources, view.hidden)
    pg = Postgres(platform.pool, tenant, view.compartments)
    schemas = SchemaRegistry(db)
    credentials = CredentialService(pg, settings.credentials_key)
    # One for the tenant, so that its limits and pauses count for everybody.
    provider = base.ai if base else AiGateway(
        pg, settings, credentials, known_names=lambda: _known_names(db, platform.users, tenant)
    )  # fmt: skip
    alerts = AlertService(db)
    logs = LogSearchService(db)
    assets = AssetService(pg, db)
    behavior = BehaviorService(db, settings)
    cases = CaseService(pg, alerts, logs)
    intel = IntelService(db, settings)
    # Servers that speak MCP answer when a person asks, and never by themselves.
    mcp = base.mcp if base else McpServers(pg, credentials)
    intel.approved = lambda: mcp.providers("lookup")
    sources = SourceService(db, tenant)
    rules, soc, hunts = RuleService(db), SocService(db), HuntService(pg, logs)
    chains = ChainService(pg, alerts)
    investigator = Investigator(logs, alerts, cases, assets, behavior, intel, provider, settings)
    assistant = AssistantService(db, provider, schemas, settings)
    integrations = IntegrationService(db, pg, sources)
    documents = DocumentService(pg)
    delivery = DeliveryService(pg, settings)
    signing = SigningService(pg, credentials)
    response = ResponseService(
        pg, settings, escalate=cases.escalate, notify=Notifier(settings).message
    )
    engine = Engine(db, settings, assets=assets, behavior=behavior)
    quality = QualityService(pg, db, delivery)
    health = HealthService(pg, db, settings, quality)
    controls = ControlService(pg, logs, health, sources)
    tools = ToolServices(
        logs=logs, hunts=hunts, clusters=ClusterService(db), alerts=alerts, cases=cases,
        chains=chains, investigator=investigator, behavior=behavior, intel=intel, assets=assets,
        rules=rules, soc=soc, posture=lambda: current(alerts, assets, behavior, sources),
        integrations=integrations.instances, ask=assistant.ask, documents=documents,
    )  # fmt: skip
    helper = SocAssistant(pg, provider, tools, platform.workers)
    usage, drift = UsageService(pg, db), DriftService(pg, db, settings, delivery)
    service_levels = ServiceLevelService(pg, delivery)
    governed = build_compliance(
        pg, db, sources=sources, quality=quality, health=health, service_levels=service_levels, response=response,
        drift=drift, usage=usage, people=lambda: platform.users.all(tenant), signing=signing, credentials=credentials, delivery=delivery,
    )  # fmt: skip
    return Services(
        mcp=mcp,
        soc_assistant=helper,
        workflows=WorkflowService(pg, provider, helper),
        documents=documents,
        delivery=delivery,
        quality=quality,
        health=health,
        canary=Canary(pg, db, settings, delivery),
        lists=ListService(pg, db),
        travel=TravelService(pg, db, alerts),
        completeness=CompletenessService(pg, db, delivery),
        assets=assets,
        behavior=behavior,
        cases=cases,
        response=response,
        playbooks=PlaybookService(pg, response, cases, settings.jwt_secret.get_secret_value()),
        work=CaseWork(pg, cases, alerts),
        desks=DeskService(pg, cases, credentials, settings.public_url),
        endpoints=EndpointService(pg, credentials),
        routing=RoutingService(db),
        hunts=hunts,
        network=NetworkService(db, pg),
        reports=ReportService(pg, db, settings),
        investigator=investigator,
        tenant=tenant,
        platform=platform,
        pg=pg,
        roles=RoleService(pg),
        limiter=base.limiter if base else RateLimit(0),
        access=AccessService(pg),
        sight=base.sight if base else ViewService(pg),
        exports=ExportService(pg),
        signing=signing,
        holds=HoldService(pg, db, logs),
        archives=ArchiveService(pg, credentials, signing),
        credentials=credentials,
        ai=provider,
        chains=chains,
        settings=settings,
        db=db,
        users=platform.users,
        audit=AuditService(db),
        schemas=schemas,
        ingestion=IngestionService(db, schemas, settings),
        dashboards=DashboardService(db),
        explorer=ExplorerService(db),
        views=SavedViewService(db),
        assistant=assistant,
        alerts=alerts,
        rules=rules,
        engine=engine,
        service_levels=service_levels,
        compliance=governed.compliance,
        findings=governed.findings,
        duties=governed.duties,
        audits=governed.audits,
        seal=governed.seal,
        controls=controls,
        boards=BoardService(pg, logs),
        sharing=SharingService(pg, settings.intel_internal_domains),
        usage=usage,
        drift=drift,
        assurance=AssuranceService(pg, db, controls, signing),
        packages=EvidencePackages(pg, db, cases, logs, provider.names, signing),
        vulnerabilities=VulnerabilityService(pg, settings),
        proposals=ProposalService(pg, db, engine, alerts),
        intel=intel,
        logs=logs,
        soc=soc,
        sources=sources,
        pipeline=PipelineRuntime(db, "http-intake", retention_days=settings.siem_retention_days),
        summarizer=AlertSummarizer(db, alerts, provider, settings),
    )


def _known_names(db: Database, users: UserService, tenant: str) -> dict[str, list[str]]:
    """People and accounts of the platform, and the names that occur in the logs."""
    people = users.all(tenant)
    rows = db.query(
        f"SELECT kind, entity FROM {db.analytics}.entity_hourly "
        "WHERE kind IN ('user', 'host') AND hour > now() - INTERVAL 30 DAY "
        "GROUP BY kind, entity ORDER BY sum(events) DESC LIMIT 50000", account="rw",
    ).rows  # fmt: skip
    return {
        "account": [*(u.email.partition("@")[0] for u in people),
                    *(e for k, e in rows if k == "user")],
        "person": [u.display_name for u in people],
        "computer": [e for k, e in rows if k == "host"],
    }  # fmt: skip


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


def signed_in(request: Request, services: ServicesDep) -> SignedIn:
    """Who this is, also when a second factor still has to be set up."""
    token = read_token(request)
    if not token:
        raise AuthenticationError("Sign in to continue.")
    who = services.platform.sign_in.check(token)
    request.state.user_id = str(who.user.id)
    return who


SignedInDep = Annotated[SignedIn, Depends(signed_in)]


def current_user(who: SignedInDep) -> User:
    return who.user


CurrentUser = Annotated[User, Depends(current_user)]


class Context:
    """The signed-in user plus the services, with a shortcut for audit records."""

    def __init__(self, request: Request, services: Services, user: User) -> None:
        self.services = services
        self.tenant = services.tenant
        self.user = user
        self.ip = client_ip(request)
        self.permissions: frozenset[Permission] = frozenset()
        self.policy = ""  # the right that the decision was about
        self.who: SignedIn | None = None
        self.view = View()

    def is_same(self, email: str) -> bool:
        """Whether an address belongs to this person, also with a second account."""
        if email.lower() == self.user.email.lower():
            return True
        other = self.services.users.by_email(email)
        return bool(other and self.services.access.same_person(other.id, self.user.id))

    @property
    def is_admin(self) -> bool:
        return self.user.role == "admin"

    def audit(
        self, action: str, resource: str = "", outcome: Outcome = "success", **details: Any
    ) -> None:
        if self.user.tenant != self.tenant:
            details["from_tenant"] = self.user.tenant
        self.services.audit.record(
            action, outcome=outcome, actor_id=str(self.user.id), actor_email=self.user.email,
            actor_role=self.user.role, resource=resource, ip=self.ip, details=details,
            session=self.who.session[:16] if self.who else "", reason=str(details.get("reason") or details.get("why") or ""),
            policy=self.policy,
        )  # fmt: skip


def require(permission: Permission, *, proof: bool = False) -> Callable[..., Context]:
    """A right, and for changes with wide effects also a fresh proof of identity, when the policy
    of the tenant asks for one."""

    def dependency(
        request: Request, control: ServicesDep, who: SignedInDep,
        x_orisoc_tenant: Annotated[str, Header(max_length=20)] = "",
        x_vigitara_tenant: Annotated[str, Header(max_length=20, include_in_schema=False)] = "",
    ) -> Context:  # fmt: skip
        user, permissions, slug = who.user, who.permissions, who.user.tenant
        if who.must_enroll:
            raise EnrollmentError("Set up a second factor first. Your role needs one.")
        wanted = x_orisoc_tenant or x_vigitara_tenant  # the old name of the header still works
        if wanted and wanted != slug:
            if "tenants:manage" not in permissions:
                Context(request, control.platform.services(slug), user).audit(
                    "access.denied", resource=f"tenant:{wanted}", outcome="denied"
                )
                raise ForbiddenError("You can only open your own tenant.")
            if not control.platform.services(wanted).usage.may_look(user.email):
                Context(request, control.platform.services(wanted), user).audit(
                    "access.denied", resource=f"tenant:{wanted}", outcome="denied", why="no grant")  # fmt: skip
                raise ForbiddenError("This tenant wants to allow a visit first. Ask for a grant.")
            slug = wanted
        services, view = control.platform.seen_by(slug, user)
        permissions = view.allowed(permissions)
        context = Context(request, services, user)
        context.permissions, context.who, context.view = permissions, who, view
        context.policy = permission
        if permission not in permissions:
            context.audit("access.denied", resource=request.url.path, outcome="denied",
                          permission=permission)  # fmt: skip
            raise ForbiddenError("Your role does not allow this.")
        if proof and who.needs_proof():
            raise ProofError("Confirm that it is you before you change this.")
        return context

    return dependency
