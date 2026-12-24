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

    clickhouse_host: str = "localhost"
    clickhouse_port: int = 8123
    clickhouse_secure: bool = False

    analytics_db: str = Field(default="analytics", pattern=IDENTIFIER)
    app_db: str = Field(default="app", pattern=IDENTIFIER)

    clickhouse_rw_user: str = Field(default="eventscope_rw", pattern=IDENTIFIER)
    clickhouse_rw_password: SecretStr = SecretStr("")
    clickhouse_ro_user: str = Field(default="eventscope_ro", pattern=IDENTIFIER)
    clickhouse_ro_password: SecretStr = SecretStr("")
    clickhouse_ai_user: str = Field(default="eventscope_ai", pattern=IDENTIFIER)
    clickhouse_ai_password: SecretStr = SecretStr("")

    # Enforced by ClickHouse settings profiles, not only by the API.
    dashboard_max_execution_seconds: int = Field(default=15, ge=1, le=300)
    dashboard_max_memory_bytes: int = Field(default=2_000_000_000, ge=50_000_000)
    ai_max_execution_seconds: int = Field(default=10, ge=1, le=120)
    ai_max_rows_to_read: int = Field(default=50_000_000, ge=1000)
    ai_max_memory_bytes: int = Field(default=1_000_000_000, ge=50_000_000)
    ai_max_result_rows: int = Field(default=1000, ge=1, le=10_000)
    ai_max_queries_per_hour: int = Field(default=2000, ge=1)


class AdminSettings(ClickHouseSettings):
    """Used only by migrations and benchmarks. The API never receives these credentials."""

    clickhouse_admin_user: str = "ch_admin"
    clickhouse_admin_password: SecretStr = SecretStr("")
    migrations_dir: Path = REPO_ROOT / "clickhouse" / "migrations"


class Settings(ClickHouseSettings):
    app_env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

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
    export_max_rows: int = Field(default=50_000, ge=1, le=1_000_000)

    ai_provider: Literal["mock", "openai_compatible", "anthropic"] = "mock"
    ai_model: str = ""
    ai_base_url: str = ""
    ai_api_key: SecretStr = SecretStr("")
    ai_timeout_seconds: float = Field(default=30, gt=0, le=300)
    ai_share_aggregates: bool = False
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
