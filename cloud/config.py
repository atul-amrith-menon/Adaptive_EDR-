"""
cloud/config.py
---------------
Centralised settings loaded from environment variables (or a .env file).
Uses pydantic-settings so all values are type-validated at startup.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Database ─────────────────────────────────────────────────────────
    mysql_host: str = Field("localhost", alias="MYSQL_HOST")
    mysql_port: int = Field(3306, alias="MYSQL_PORT")
    mysql_user: str = Field("edr_user", alias="MYSQL_USER")
    mysql_password: str = Field(..., alias="MYSQL_PASSWORD")
    mysql_database: str = Field("edr_db", alias="MYSQL_DATABASE")

    @property
    def database_url(self) -> str:
        return (
            f"mysql+pymysql://{self.mysql_user}:{self.mysql_password}"
            f"@{self.mysql_host}:{self.mysql_port}/{self.mysql_database}"
            f"?charset=utf8mb4"
        )

    # ── TLS ──────────────────────────────────────────────────────────────
    tls_cert_file: str = Field("../certs/server.crt", alias="TLS_CERT_FILE")
    tls_key_file: str = Field("../certs/server.key", alias="TLS_KEY_FILE")
    ca_cert_file: str = Field("../certs/ca.crt", alias="CA_CERT_FILE")

    # ── Groq LLM ─────────────────────────────────────────────────────────
    groq_api_key: str = Field(..., alias="GROQ_API_KEY")
    groq_model: str = Field(
        "llama-3.3-70b-versatile", alias="GROQ_MODEL"
    )
    groq_base_url: str = Field(
        "https://api.groq.com", alias="GROQ_BASE_URL"
    )

    # ── Application ──────────────────────────────────────────────────────
    app_host: str = Field("0.0.0.0", alias="APP_HOST")
    app_port: int = Field(8443, alias="APP_PORT")
    debug: bool = Field(False, alias="DEBUG")
    log_level: str = Field("INFO", alias="LOG_LEVEL")

    # ── Rate limiting ────────────────────────────────────────────────────
    rate_limit_ingest: str = Field("100/minute", alias="RATE_LIMIT_INGEST")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached Settings singleton."""
    return Settings()  # type: ignore[call-arg]
