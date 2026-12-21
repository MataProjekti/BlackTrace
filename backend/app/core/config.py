from __future__ import annotations

from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables with safe defaults."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    project_name: str = "BLACKTRACE"
    environment: str = "development"
    debug: bool = True
    api_v1_prefix: str = "/api/v1"

    # Accept comma-separated string or JSON-style list from env.
    backend_cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    database_url: str = "postgresql+asyncpg://blacktrace:blacktrace@postgres:5432/blacktrace"
    redis_url: str = "redis://redis:6379/2"
    celery_broker_url: str = "redis://redis:6379/0"
    celery_result_backend: str = "redis://redis:6379/1"

    jwt_secret_key: str = "change-me-in-development"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    # Base64-encoded 32-byte key. Empty is allowed at import; MFA setup/verify fails clearly when unset.
    mfa_encryption_key: str = ""

    rate_limit_default_per_min: int = 100
    rate_limit_window_seconds: int = 60
    login_rate_limit_per_min: int = 5
    lockout_threshold: int = 5

    log_level: str = "INFO"

    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str = ""
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    nvd_backfill_days: int = 120
    nvd_incremental_overlap_minutes: int = 5

    # When true (tests/dev without a broker), Celery-style jobs run inline in the request.
    inline_tasks: bool = False
    sync_rate_limit_per_hour: int = 10
    ws_ticket_ttl_seconds: int = 60
    simulator_max_duration_seconds: int = 1800
    simulator_step_delay_seconds: float = 0.25

    # First-run bootstrap administrator (created by `python -m app.core.seed`).
    # The password is temporary; the account must change it on first login.
    bootstrap_admin_email: str = "aleksovmateja050@gmail.com"
    bootstrap_admin_password: str = "mateja999"
    bootstrap_org_name: str = "Workspace"

    # Passive website analysis limits (no active exploitation is ever performed).
    website_analysis_timeout_seconds: float = 8.0
    website_analysis_max_bytes: int = 300_000

    # Website Threat Intelligence & Abuse Reporting Center.
    # Optional base64-encoded 32-byte key for encrypting stored provider API keys.
    # Falls back to MFA_ENCRYPTION_KEY, then a key derived from JWT_SECRET_KEY (dev only).
    intel_encryption_key: str = ""
    website_intel_timeout_seconds: float = 8.0
    website_intel_max_bytes: int = 400_000
    # Optional environment-level provider keys. Per-organization keys set in the UI take priority.
    safe_browsing_api_key: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""
    urlhaus_auth_key: str = ""
    phishtank_app_key: str = ""

    @field_validator("backend_cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                # Let pydantic-settings/json parsing handle list-like values.
                return value
            return [origin.strip() for origin in raw.split(",") if origin.strip()]
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
