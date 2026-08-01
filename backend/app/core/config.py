"""Application configuration.

All settings are read from environment variables (or a .env file),
so the same code runs locally, in Docker, and in CI without changes.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    app_name: str = "Threat Dashboard API"
    environment: str = "development"  # development | test | production
    api_v1_prefix: str = "/api/v1"

    # Default matches docker-compose; override with DATABASE_URL.
    database_url: str = (
        "postgresql+psycopg://threat:threat@localhost:5432/threatdb"
    )

    # Comma-separated list of allowed frontend origins.
    cors_origins: str = "http://localhost:5173"

    # Optional; raises the NVD rate limit from 5 to 50 requests/30s.
    nvd_api_key: str | None = None

    # Optional; when set, daily report summaries are written by Claude
    # instead of the deterministic template. See app/services/summary.py.
    anthropic_api_key: str | None = None

    # Optional; when set, /admin/* routes require this value in the
    # X-Admin-Api-Key header. Unset (the default) leaves them open, which
    # matches today's zero-config local/demo setup. See app/core/security.py.
    admin_api_key: str | None = None

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
