"""Puts the services for obligations, controls, findings, duties and audits together, for the API and for
the detection service."""

from collections.abc import Callable
from dataclasses import dataclass

from app.compliance.audits import AuditService
from app.compliance.duties import DutyService
from app.compliance.findings import FindingService
from app.compliance.measure import ComplianceService, Measured
from app.compliance.obligations import ObligationService
from app.compliance.seal import SealService
from app.core.clickhouse import Database
from app.core.postgres import Postgres
from app.services.credentials import CredentialService
from app.services.signing import SigningService
from app.services.users import User
from app.siem.delivery import DeliveryService
from app.siem.drift import DriftService
from app.siem.health import HealthService
from app.siem.quality import QualityService
from app.siem.response import ResponseService
from app.siem.service_levels import ServiceLevelService
from app.siem.sources import SourceService
from app.siem.usage import UsageService


@dataclass
class Governed:
    compliance: ComplianceService
    findings: FindingService
    duties: DutyService
    audits: AuditService
    seal: SealService


def build_compliance(
    pg: Postgres, db: Database, *, sources: SourceService, quality: QualityService, health: HealthService,
    service_levels: ServiceLevelService, response: ResponseService, drift: DriftService, usage: UsageService,
    people: Callable[[], list[User]], signing: SigningService, credentials: CredentialService, delivery: DeliveryService,
) -> Governed:  # fmt: skip
    obligations, findings = ObligationService(pg), FindingService(pg, delivery)
    seal = SealService(pg, db, signing, credentials)
    measured = Measured(
        pg, db, sources=sources, quality=quality, health=health, service_levels=service_levels, response=response, drift=drift,
        usage=usage, people=people, audit=seal, obligations=obligations,
    )  # fmt: skip
    return Governed(
        ComplianceService(pg, measured, findings), findings, DutyService(pg, obligations, delivery),
        AuditService(pg, db, obligations, findings), seal,
    )  # fmt: skip
