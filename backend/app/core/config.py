"""Environment-based configuration. Every setting is documented in .env.example."""

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PLACEHOLDER_PREFIX = "change-me"
IDENTIFIER = r"^[a-z][a-z0-9_]{0,62}$"
REPO_ROOT = Path(__file__).resolve().parents[3]


class ClickHouseSettings(BaseSettings):
    """Connection settings shared by the API and the command-line jobs."""

    model_config = SettingsConfigDict(extra="ignore")

    clickhouse_host: str = "localhost"  # several with commas, for a cluster
    clickhouse_port: int = 8123
    clickhouse_secure: bool = False
    clickhouse_ca_file: str = ""  # for a certificate of a private CA

    analytics_db: str = Field(default="analytics", pattern=IDENTIFIER)
    app_db: str = Field(default="app", pattern=IDENTIFIER)

    clickhouse_rw_user: str = Field(default="orisoc_rw", pattern=IDENTIFIER)
    clickhouse_rw_password: SecretStr = SecretStr("")
    clickhouse_ro_user: str = Field(default="orisoc_ro", pattern=IDENTIFIER)
    clickhouse_ro_password: SecretStr = SecretStr("")
    clickhouse_ai_user: str = Field(default="orisoc_ai", pattern=IDENTIFIER)
    clickhouse_ai_password: SecretStr = SecretStr("")

    clickhouse_ingest_user: str = Field(default="orisoc_ingest", pattern=IDENTIFIER)
    clickhouse_ingest_password: SecretStr = SecretStr("")

    # Enforced by ClickHouse settings profiles, not only by the API.
    dashboard_max_execution_seconds: int = Field(default=15, ge=1, le=300)
    dashboard_max_memory_bytes: int = Field(default=2_000_000_000, ge=50_000_000)
    ai_max_execution_seconds: int = Field(default=10, ge=1, le=120)
    ai_max_rows_to_read: int = Field(default=50_000_000, ge=1000)
    ai_max_memory_bytes: int = Field(default=1_000_000_000, ge=50_000_000)
    ai_max_result_rows: int = Field(default=1000, ge=1, le=10_000)
    ai_max_queries_per_hour: int = Field(default=2000, ge=1)


class PostgresSettings(BaseSettings):
    """Cases, assets, response actions and reports."""

    model_config = SettingsConfigDict(extra="ignore")

    postgres_host: str = "localhost"  # several with commas: the one that can be written to
    postgres_port: int = 5432
    postgres_db: str = Field(default="orisoc", pattern=IDENTIFIER)
    postgres_app_user: str = Field(default="orisoc_app", pattern=IDENTIFIER)
    postgres_app_password: SecretStr = SecretStr("")


class AdminSettings(ClickHouseSettings, PostgresSettings):
    """Used only by migrations and benchmarks. The API never receives these credentials."""

    clickhouse_admin_user: str = "ch_admin"
    clickhouse_admin_password: SecretStr = SecretStr("")
    migrations_dir: Path = REPO_ROOT / "clickhouse" / "migrations"
    # Tables with a copy on each server. Only for a new installation, see HIGH_AVAILABILITY.md.
    clickhouse_replicated: bool = False
    postgres_admin_user: str = Field(default="orisoc_owner", pattern=IDENTIFIER)
    postgres_admin_password: SecretStr = SecretStr("")
    postgres_migrations_dir: Path = REPO_ROOT / "postgres" / "migrations"
    # 0 keeps everything on the first disk. Needs one of the docker-compose.cold-*.yml files.
    cold_storage_after_days: int = Field(default=0, ge=0, le=3650)


Severity = Literal["informational", "low", "medium", "high", "critical"]


class ServiceSettings(ClickHouseSettings):
    """Shared by the API, the collector and the detector."""

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    instance_name: str = Field(default="", max_length=60)  # when several run
    siem_retention_days: int = Field(default=90, ge=1, le=3650)
    # Turns references of payments, accounts and customers into tokens before they are stored.
    data_token_key: SecretStr = SecretStr("")
    # Also look for card numbers in the lines of every other source.
    mask_card_numbers: bool = False


class CollectorSettings(ServiceSettings):
    """The collector is reachable from the network, so it only gets the ingest account."""

    collector_name: str = Field(default="collector-1", max_length=60)
    syslog_host: str = "0.0.0.0"  # noqa: S104  # inside its container
    syslog_port: int = Field(default=5514, ge=0, le=65535)
    syslog_tls_port: int = Field(default=6514, ge=0, le=65535)
    # -1 turns a port off, 0 takes any free one.
    flow_port: int = Field(default=2055, ge=-1, le=65535)
    sflow_port: int = Field(default=6343, ge=-1, le=65535)
    snmp_port: int = Field(default=5162, ge=-1, le=65535)
    syslog_tls_cert: str = ""
    syslog_tls_key: str = ""
    syslog_tls_client_ca: str = ""
    collector_accept_unknown: bool = True
    plugins_dir: Path = Path("/plugins")
    collector_batch_rows: int = Field(default=5000, ge=1, le=50_000)
    collector_flush_seconds: float = Field(default=1.0, gt=0, le=60)
    collector_max_buffer: int = Field(default=100_000, ge=1000)
    # Addresses and networks whose events go first when more arrives than can be stored, such as
    # payment systems and domain controllers. Events of the others are left out before theirs.
    collector_priority_senders: str = Field(default="", max_length=10_000)
    collector_max_connections: int = Field(default=1000, ge=1)
    spool_dir: Path = Path("/var/lib/orisoc/spool")
    spool_max_bytes: int = Field(default=1_000_000_000, ge=0)


class IntelSettings(ServiceSettings, PostgresSettings):
    """Threat intelligence and notifications. Everything here is off until it is configured."""

    # Encrypts passwords that were typed in the console. See app/services/credentials.py.
    credentials_key: SecretStr = SecretStr("")
    plugins_dir: Path = Path("/plugins")

    virustotal_api_key: SecretStr = SecretStr("")
    virustotal_base_url: str = "https://www.virustotal.com/api/v3"
    virustotal_requests_per_minute: int = Field(default=4, ge=1)
    virustotal_requests_per_day: int = Field(default=500, ge=1)
    opencti_url: str = ""
    opencti_token: SecretStr = SecretStr("")
    opencti_ca_file: str = ""
    opencti_sync_minutes: int = Field(default=60, ge=5)
    opencti_min_score: int = Field(default=50, ge=0, le=100)
    opencti_max_indicators: int = Field(default=200_000, ge=1)
    intel_cache_hours: int = Field(default=24, ge=1)
    intel_auto_enrich: bool = False
    # Comma-separated. Names under these domains are never sent to an outside service.
    intel_internal_domains: str = "local,lan,internal,corp,home.arpa"

    alert_webhook_url: SecretStr = SecretStr("")
    alert_webhook_min_severity: Severity = "high"
    public_url: str = "http://127.0.0.1:8080"

    # Public lists of vulnerabilities. Empty: only files that somebody imports.
    cve_feed_url: str = ""
    cve_api_key: SecretStr = SecretStr("")
    exploited_feed_url: str = ""
    cve_feed_hours: int = Field(default=6, ge=1, le=168)

    # A harmless test event takes the whole way every so many minutes. 0 turns it off.
    canary_minutes: int = Field(default=0, ge=0, le=1440)
    canary_target: str = "collector:5514"
    # The channel that has to accept a message about it. Empty: the check ends with the rule.
    canary_channel: str = ""

    # Mail. Off without a host.
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: Literal["starttls", "tls", "none"] = "starttls"
    smtp_user: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = ""
    smtp_ca_file: str = ""
    # Comma-separated. Empty: any recipient that an administrator enters.
    smtp_allowed_domains: str = ""

    # Response actions are simulated until this is "live". Live actions need an approval.
    response_mode: Literal["simulation", "live"] = "simulation"
    response_webhook_url: SecretStr = SecretStr("")
    response_webhook_secret: SecretStr = SecretStr("")
    response_self_approval: bool = False
    response_approval_hours: int = Field(default=24, ge=1, le=168)
    # Comma-separated addresses, networks, domains, hosts and users that no action may touch.
    response_protected: str = ""
    response_approved_programs: str = ""

    behavior_interval_minutes: int = Field(default=60, ge=5, le=1440)
    behavior_history_days: int = Field(default=21, ge=7, le=90)
    behavior_alert_score: int = Field(default=80, ge=50, le=101)

    detection_interval_seconds: int = Field(default=60, ge=5, le=3600)
    # For the rules that are marked as urgent.
    detection_urgent_seconds: int = Field(default=10, ge=2, le=300)
    detection_lateness_seconds: int = Field(default=300, ge=0, le=3600)
    detection_backfill_hours: int = Field(default=24, ge=0, le=168)


class InputSettings(IntelSettings):
    """For the service that fetches logs from elsewhere."""

    secrets_dir: Path = Path("/run/orisoc-secrets")
    import_dir: Path = Path("/import")


class Settings(IntelSettings):
    app_env: Literal["development", "test", "production"] = "development"

    jwt_secret: SecretStr = SecretStr("")
    access_token_minutes: int = Field(default=480, ge=5, le=1440)
    cookie_secure: bool = False
    login_max_failures: int = Field(default=10, ge=1)
    login_window_seconds: int = Field(default=300, ge=10)

    seed_demo_users: bool = False
    demo_password: SecretStr = SecretStr("")
    seed_sample_data: bool = False

    max_upload_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)
    max_json_events: int = Field(default=10_000, ge=1)
    ingest_chunk_rows: int = Field(default=10_000, ge=100, le=100_000)
    max_stored_rejects: int = Field(default=10_000, ge=0)
    max_log_body_bytes: int = Field(default=20 * 1024 * 1024, ge=1024)
    export_max_rows: int = Field(default=50_000, ge=1, le=1_000_000)

    ai_provider: Literal["mock", "openai_compatible", "anthropic"] = "mock"
    ai_model: str = ""
    ai_base_url: str = ""
    ai_api_key: SecretStr = SecretStr("")
    ai_is_local: bool = False
    ai_timeout_seconds: float = Field(default=60, gt=0, le=300)
    ai_share_aggregates: bool = False
    ai_share_alert_context: bool = False
    ai_share_events: bool = False
    ai_requests_per_minute: int = Field(default=20, ge=1)

    @model_validator(mode="after")
    def _check_secrets(self) -> Self:
        if len(self.jwt_secret.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        if self.ai_provider != "mock" and not self.ai_model:
            raise ValueError("AI_MODEL is required unless AI_PROVIDER=mock")
        if self.ai_provider == "anthropic" and not self.ai_api_key.get_secret_value():
            raise ValueError("AI_API_KEY is required when AI_PROVIDER=anthropic")
        if self.seed_demo_users and not self.demo_password.get_secret_value():
            raise ValueError("DEMO_PASSWORD is required when SEED_DEMO_USERS=true")
        if self.app_env == "production":
            self._check_production()
        return self

    def _check_production(self) -> None:
        secrets = {
            "JWT_SECRET": self.jwt_secret,
            "CLICKHOUSE_RW_PASSWORD": self.clickhouse_rw_password,
            "CLICKHOUSE_RO_PASSWORD": self.clickhouse_ro_password,
            "CLICKHOUSE_AI_PASSWORD": self.clickhouse_ai_password,
            "CLICKHOUSE_INGEST_PASSWORD": self.clickhouse_ingest_password,
            "POSTGRES_APP_PASSWORD": self.postgres_app_password,
        }
        weak = [
            name
            for name, secret in secrets.items()
            if not secret.get_secret_value()
            or secret.get_secret_value().startswith(PLACEHOLDER_PREFIX)
        ]
        if weak:
            raise ValueError(f"Set real values in production for: {', '.join(weak)}")
        if self.seed_demo_users:
            raise ValueError("SEED_DEMO_USERS must be false in production")
        if not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true in production")


@lru_cache
def get_settings() -> Settings:
    return Settings()
