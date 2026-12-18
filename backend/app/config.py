"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    app_name: str = field(default_factory=lambda: os.getenv("APP_NAME", "CYBER INTEL AI"))
    api_prefix: str = field(default_factory=lambda: os.getenv("API_PREFIX", "/api/v1"))
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./cyber_intel_dev.db")
    )
    jwt_secret_key: str = field(
        default_factory=lambda: os.getenv("JWT_SECRET_KEY") or secrets.token_urlsafe(48)
    )
    jwt_expire_minutes: int = field(
        default_factory=lambda: int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    )
    officer_id_prefix: str = field(
        default_factory=lambda: os.getenv("OFFICER_ID_PREFIX", "CIA-OFF")
    )
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            o.strip()
            for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:8000").split(",")
            if o.strip()
        )
    )
    google_oauth_client_id: str = field(
        default_factory=lambda: os.getenv("GOOGLE_OAUTH_CLIENT_ID", "")
    )
    bootstrap_super_admin_email: str = field(
        default_factory=lambda: os.getenv("BOOTSTRAP_SUPER_ADMIN_EMAIL", "superadmin@cyberintel.gov.in")
    )
    bootstrap_super_admin_password: str = field(
        default_factory=lambda: os.getenv("BOOTSTRAP_SUPER_ADMIN_PASSWORD", "ChangeMe!Strong2026")
    )
    bootstrap_super_admin_name: str = field(
        default_factory=lambda: os.getenv("BOOTSTRAP_SUPER_ADMIN_NAME", "Chief Cyber Nodal Officer")
    )
    rate_limit_auth_per_minute: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_AUTH_PER_MINUTE", "30"))
    )


def get_settings() -> Settings:
    return Settings()
