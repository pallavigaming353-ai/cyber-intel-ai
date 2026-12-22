"""Application configuration loaded from environment variables (and optional .env).

Security invariants enforced here:
- No hardcoded default Super Admin password.
- No placeholder or weak JWT_SECRET_KEY in any environment.
- No silent ephemeral JWT_SECRET_KEY fallback outside development/testing.
- Secure cookie defaults and strict CORS wildcard rejection outside dev/test.
"""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

_PLACEHOLDER_PREFIXES = ("REPLACE_WITH", "CHANGEME", "CHANGE_ME", "YOUR_")
_WEAK_SECRET_VALUES = {"secret", "dev", "test", "password", "changeme", "default"}
_DEV_LIKE_ENVS = {"development", "dev", "testing", "test"}


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    val = raw.strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes", "on")


def _parse_csv_tuple(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _is_placeholder_secret(value: str) -> bool:
    upper = value.strip().upper()
    return (
        any(upper.startswith(p) for p in _PLACEHOLDER_PREFIXES)
        or value.strip().lower() in _WEAK_SECRET_VALUES
    )


def _load_dotenv_if_present() -> None:
    """Load key=value pairs from repo-root .env without overriding existing os.environ."""
    if os.getenv("APP_ENV", "").strip().lower() in ("testing", "test"):
        return
    repo_root = Path(__file__).resolve().parents[2]
    env_file = repo_root / ".env"
    if not env_file.is_file():
        return
    try:
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if (len(val) >= 2) and (val[0] == val[-1]) and val[0] in ("'", '"'):
                val = val[1:-1]
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError as exc:
        logger.warning("Unable to read .env file: %s", exc)


def _resolve_jwt_secret(app_env: str) -> str:
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    is_dev_like = app_env.strip().lower() in _DEV_LIKE_ENVS

    if env_secret:
        if _is_placeholder_secret(env_secret) or len(env_secret) < 32:
            raise RuntimeError(
                "Invalid JWT_SECRET_KEY: must be at least 32 characters and not a "
                "placeholder or weak value."
            )
        return env_secret

    if not is_dev_like:
        raise RuntimeError(
            f"JWT_SECRET_KEY must be explicitly configured when APP_ENV={app_env!r} "
            "(minimum 32 random characters). Refusing to generate an ephemeral secret."
        )

    logger.warning(
        "JWT_SECRET_KEY not set in %s mode; generating ephemeral process secret. "
        "Sessions will not survive restarts or multiple workers.",
        app_env,
    )
    return secrets.token_urlsafe(48)


@dataclass(frozen=True)
class Settings:
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development").strip())
    app_name: str = field(default_factory=lambda: os.getenv("APP_NAME", "CYBER INTEL AI"))
    api_prefix: str = field(default_factory=lambda: os.getenv("API_PREFIX", "/api/v1"))
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./cyber_intel_dev.db")
    )
    jwt_secret_key: str = field(default="")
    jwt_expire_minutes: int = field(
        default_factory=lambda: int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    )
    jwt_issuer: str = field(default_factory=lambda: os.getenv("JWT_ISSUER", "cyber-intel-ai"))
    jwt_audience: str = field(default_factory=lambda: os.getenv("JWT_AUDIENCE", "cyber-intel-ai-api"))
    officer_id_prefix: str = field(
        default_factory=lambda: os.getenv("OFFICER_ID_PREFIX", "CIA-OFF")
    )
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: _parse_csv_tuple(
            os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:8000")
        )
    )
    google_oauth_client_id: str = field(
        default_factory=lambda: os.getenv("GOOGLE_OAUTH_CLIENT_ID", "").strip()
    )
    bootstrap_super_admin_email: str = field(
        default_factory=lambda: os.getenv("BOOTSTRAP_SUPER_ADMIN_EMAIL", "superadmin@cyberintel.gov.in")
    )
    bootstrap_super_admin_password: str = field(
        default_factory=lambda: os.getenv("BOOTSTRAP_SUPER_ADMIN_PASSWORD", "")
    )
    bootstrap_super_admin_name: str = field(
        default_factory=lambda: os.getenv("BOOTSTRAP_SUPER_ADMIN_NAME", "Chief Cyber Nodal Officer")
    )
    bootstrap_must_rotate_password: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("BOOTSTRAP_MUST_ROTATE_PASSWORD"), True)
    )
    # Browser cookie & CSRF settings (Decision #5 & #7: HttpOnly + SameSite=Lax initially)
    session_cookie_name: str = field(
        default_factory=lambda: os.getenv("SESSION_COOKIE_NAME", "cia_session")
    )
    csrf_cookie_name: str = field(
        default_factory=lambda: os.getenv("CSRF_COOKIE_NAME", "cia_csrf")
    )
    csrf_header_name: str = "X-CSRF-Token"
    cookie_secure: bool | None = field(default=None)
    cookie_samesite: str = field(
        default_factory=lambda: os.getenv("COOKIE_SAMESITE", "lax").strip().lower()
    )
    cookie_domain: str = field(default_factory=lambda: os.getenv("COOKIE_DOMAIN", "").strip())
    # Proxy / rate-limit / lockout controls
    trusted_proxy_cidrs: tuple[str, ...] = field(
        default_factory=lambda: _parse_csv_tuple(os.getenv("TRUSTED_PROXY_CIDRS", ""))
    )
    rate_limit_auth_per_minute: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_AUTH_PER_MINUTE", "30"))
    )
    rate_limit_max_tracked_ips: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_MAX_TRACKED_IPS", "10000"))
    )
    auth_max_failed_attempts: int = field(
        default_factory=lambda: int(os.getenv("AUTH_MAX_FAILED_ATTEMPTS", "5"))
    )
    auth_lockout_minutes: int = field(
        default_factory=lambda: int(os.getenv("AUTH_LOCKOUT_MINUTES", "15"))
    )
    # Optional audit HMAC key (separate from DB credentials)
    audit_hmac_key: str = field(default_factory=lambda: os.getenv("AUDIT_HMAC_KEY", ""))
    # Optional worker shared secret (for distributed nonce guard)
    worker_shared_secret: str = field(
        default_factory=lambda: os.getenv("WORKER_SHARED_SECRET", "")
    )
    # P2 OSINT Engine configuration (server-side ONLY; NEVER exposed to frontend)
    osint_http_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("OSINT_HTTP_TIMEOUT_SECONDS", "10.0"))
    )
    osint_max_concurrency: int = field(
        default_factory=lambda: int(os.getenv("OSINT_MAX_CONCURRENCY", "6"))
    )
    osint_max_retries: int = field(
        default_factory=lambda: int(os.getenv("OSINT_MAX_RETRIES", "1"))
    )
    osint_tool_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("OSINT_TOOL_TIMEOUT_SECONDS", "45.0"))
    )
    osint_tool_max_output_bytes: int = field(
        default_factory=lambda: int(os.getenv("OSINT_TOOL_MAX_OUTPUT_BYTES", "524288"))
    )
    osint_rate_limit_per_minute: int = field(
        default_factory=lambda: int(os.getenv("OSINT_RATE_LIMIT_PER_MINUTE", "20"))
    )
    evidence_vault_dir: str = field(
        default_factory=lambda: os.getenv("EVIDENCE_VAULT_DIR", "./data/evidence_vault")
    )
    evidence_max_upload_bytes: int = field(
        default_factory=lambda: int(os.getenv("EVIDENCE_MAX_UPLOAD_BYTES", "5242880"))
    )
    # Optional third-party API keys (all zero-mandatory; providers mark not_configured when absent)
    hibp_api_key: str = field(default_factory=lambda: os.getenv("HIBP_API_KEY", "").strip())
    ipinfo_token: str = field(default_factory=lambda: os.getenv("IPINFO_TOKEN", "").strip())
    abuseipdb_api_key: str = field(default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY", "").strip())
    virustotal_api_key: str = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY", "").strip())
    greynoise_api_key: str = field(default_factory=lambda: os.getenv("GREYNOISE_API_KEY", "").strip())
    otx_api_key: str = field(default_factory=lambda: os.getenv("OTX_API_KEY", "").strip())
    urlscan_api_key: str = field(default_factory=lambda: os.getenv("URLSCAN_API_KEY", "").strip())
    google_cse_api_key: str = field(default_factory=lambda: os.getenv("GOOGLE_CSE_API_KEY", "").strip())
    google_cse_cx: str = field(default_factory=lambda: os.getenv("GOOGLE_CSE_CX", "").strip())
    # OpenAPI docs toggle (disabled in production unless explicitly enabled)
    docs_enabled: bool | None = field(default=None)

    def __post_init__(self) -> None:
        env_lower = self.app_env.strip().lower()
        is_dev_like = env_lower in _DEV_LIKE_ENVS

        # Validate or resolve JWT secret
        if not self.jwt_secret_key:
            object.__setattr__(self, "jwt_secret_key", _resolve_jwt_secret(self.app_env))
        elif _is_placeholder_secret(self.jwt_secret_key) or len(self.jwt_secret_key) < 32:
            raise RuntimeError(
                "Invalid JWT_SECRET_KEY: must be at least 32 characters and not a "
                "placeholder or weak value."
            )

        # Default cookie_secure based on environment
        if self.cookie_secure is None:
            env_cs = os.getenv("COOKIE_SECURE")
            default_secure = not is_dev_like
            object.__setattr__(self, "cookie_secure", _parse_bool(env_cs, default_secure))

        # Enforce allowed SameSite policy
        if self.cookie_samesite not in ("lax", "strict", "none"):
            raise RuntimeError(
                f"Invalid COOKIE_SAMESITE={self.cookie_samesite!r}; expected lax, strict, or none."
            )
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise RuntimeError("COOKIE_SAMESITE='none' requires COOKIE_SECURE=true.")

        # Enforce mandatory rotation in non-dev environments
        if not is_dev_like and not self.bootstrap_must_rotate_password:
            raise RuntimeError(
                "BOOTSTRAP_MUST_ROTATE_PASSWORD cannot be disabled outside development/testing."
            )

        # Reject wildcard CORS outside dev/test
        if not is_dev_like and "*" in self.cors_origins:
            raise RuntimeError(
                "Wildcard '*' in CORS_ORIGINS is forbidden outside development/testing "
                "when credentials/cookies are enabled."
            )

        # Default OpenAPI docs availability
        if self.docs_enabled is None:
            env_docs = os.getenv("DOCS_ENABLED")
            object.__setattr__(self, "docs_enabled", _parse_bool(env_docs, is_dev_like))

    @property
    def is_dev_like(self) -> bool:
        return self.app_env.strip().lower() in _DEV_LIKE_ENVS


def get_settings() -> Settings:
    _load_dotenv_if_present()
    return Settings()
