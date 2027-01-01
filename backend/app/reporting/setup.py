"""Puts the reports together, for the API and for the detection service.

A report is always made with the eyes of one person: the database connection leaves out the cases
of groups that the person is not in, before anything is counted.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.compliance.setup import build_compliance
from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.postgres import Postgres
from app.reporting.engine import ReportEngine
from app.reporting.schedule import ScheduleService
from app.services.access import View, ViewService
from app.services.credentials import CredentialService
from app.services.roles import RoleService
from app.services.signing import SigningService
from app.services.users import ROLE_PERMISSIONS, Permission, User, people_of
from app.siem.alerts import AlertService
from app.siem.assets import AssetService
from app.siem.cases import CaseService
from app.siem.casework import CaseWork
from app.siem.delivery import DeliveryService
from app.siem.detections import RuleService
from app.siem.drift import DriftService
from app.siem.health import HealthService
from app.siem.holds import HoldService
from app.siem.logs import LogSearchService
from app.siem.notify import Notifier
from app.siem.quality import QualityService
from app.siem.response import ResponseService
from app.siem.service_levels import ServiceLevelService
from app.siem.sources import SourceService
from app.siem.usage import UsageService


@dataclass
class Sources:
    """What datasets and metrics read. The services of the API have the same names."""

    pg: Postgres
    db: Database
    alerts: AlertService
    cases: CaseService
    work: CaseWork
    assets: AssetService
    rules: RuleService
    health: HealthService
    quality: QualityService
    service_levels: ServiceLevelService
    response: ResponseService
    holds: HoldService
    usage: UsageService
    drift: DriftService
    compliance: Any
    seal: Any


def sources_for(settings: IntelSettings, pg: Postgres, db: Database) -> Sources:
    alerts, logs, delivery = AlertService(db), LogSearchService(db), DeliveryService(pg, settings)
    cases, quality = CaseService(pg, alerts, logs), QualityService(pg, db, delivery)
    health = HealthService(pg, db, settings, quality)
    response = ResponseService(
        pg, settings, escalate=cases.escalate, notify=Notifier(settings).message
    )
    levels, usage = ServiceLevelService(pg, delivery), UsageService(pg, db)
    drift, credentials = (
        DriftService(pg, db, settings, delivery),
        CredentialService(pg, settings.credentials_key),
    )
    governed = build_compliance(
        pg, db, sources=SourceService(db, pg.tenant), quality=quality, health=health, service_levels=levels, response=response, drift=drift, usage=usage,
        people=lambda: people_of(db, pg.tenant), signing=SigningService(pg, credentials), credentials=credentials, delivery=delivery)  # fmt: skip
    return Sources(pg, db, alerts, cases, CaseWork(pg, cases, alerts), AssetService(pg, db), RuleService(db), health, quality, levels, response,
                   HoldService(pg, db, logs), usage, drift, governed.compliance, governed.seal)  # fmt: skip


def rights_from(pg: Postgres, db: Database) -> Callable[[str], tuple[User | None, frozenset[Permission]]]:  # fmt: skip
    """Who somebody is and may do at this moment. Rights for a short time do not count."""

    def rights(email: str) -> tuple[User | None, frozenset[Permission]]:
        user = next((u for u in people_of(db, pg.tenant) if u.email.lower() == email.lower()), None)
        if user is None or not user.is_active:
            return user, frozenset()
        own = ROLE_PERMISSIONS.get(user.role)
        found = (
            own if own is not None else RoleService(pg).permissions().get(user.role, frozenset())
        )
        return user, ViewService(pg).of(user).allowed(found)

    return rights


def scheduler(settings: IntelSettings, pg: Postgres, db: Database, provider: Any = None) -> ScheduleService:  # fmt: skip
    def seen_by(user: User) -> tuple[ReportEngine, Sources]:
        view: View = ViewService(pg).of(user)
        own = Postgres(pg.pool, pg.tenant, view.compartments)
        limited = db.only(view.sources, view.hidden) if view.limits_logs else db
        return ReportEngine(own, view), sources_for(settings, own, limited)

    return ScheduleService(
        pg, rights_from(pg, db), seen_by, DeliveryService(pg, settings), provider
    )
