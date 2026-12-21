from __future__ import annotations

from app.core.config import Settings


def test_defaults() -> None:
    settings = Settings()

    assert settings.project_name == "BLACKTRACE"
    assert settings.environment == "development"
    assert settings.api_v1_prefix == "/api/v1"
    assert settings.jwt_algorithm == "HS256"
    assert settings.access_token_expire_minutes == 15
    assert settings.refresh_token_expire_days == 7
    assert settings.log_level == "INFO"
    assert isinstance(settings.backend_cors_origins, list)


def test_env_override_and_comma_cors(monkeypatch) -> None:
    monkeypatch.setenv("PROJECT_NAME", "CUSTOM")
    monkeypatch.setenv("DEBUG", "false")
    monkeypatch.setenv("BACKEND_CORS_ORIGINS", "https://one.example,https://two.example")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@db:5432/test")

    settings = Settings()

    assert settings.project_name == "CUSTOM"
    assert settings.debug is False
    assert settings.backend_cors_origins == [
        "https://one.example",
        "https://two.example",
    ]
    assert settings.database_url == "postgresql+asyncpg://u:p@db:5432/test"
