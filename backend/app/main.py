"""CYBER INTEL AI — FastAPI Application Entrypoint (P1a React/Vite + P1b Pooled PostgreSQL)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.audit import record_audit_event
from app.config import Settings, get_settings
from app.database import Database
from app.evidence.vault import EvidenceVault
from app.osint.orchestrator import InvestigationOrchestrator
from app.rbac import get_client_ip
from app.routers import admin, auth, investigations, osint
from app.security import GoogleVerifierFn, verify_google_id_token

_RATE_LIMITED_AUTH_PATHS = ("/auth/login", "/auth/register", "/auth/oauth/google")


def create_app(
    settings: Optional[Settings] = None,
    google_verifier: Optional[GoogleVerifierFn] = None,
    osint_http_client_factory=None,
    osint_dns_resolver=None,
) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.database_url, officer_id_prefix=cfg.officer_id_prefix)
    db.init_schema()
    bootstrapped = db.bootstrap_super_admin(cfg)
    if bootstrapped:
        with db.connection() as conn:
            record_audit_event(
                conn,
                action="system.bootstrap_super_admin",
                actor_user_id=bootstrapped["id"],
                actor_officer_id=bootstrapped["officer_id"],
                actor_role="super_admin",
                severity="info",
                target_type="officer",
                target_id=bootstrapped["id"],
                details={
                    "email": bootstrapped["email"],
                    "must_rotate_password": bootstrapped["must_rotate_password"],
                },
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            db.close()

    app = FastAPI(
        title=cfg.app_name,
        description="One Platform. Multiple Intelligence Sources. Smarter Investigations.",
        version="0.3.0-p2-osint-engine",
        docs_url="/docs" if cfg.docs_enabled else None,
        redoc_url="/redoc" if cfg.docs_enabled else None,
        openapi_url="/openapi.json" if cfg.docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.google_verifier = google_verifier or verify_google_id_token
    app.state.evidence_vault = EvidenceVault(
        db,
        vault_dir=cfg.evidence_vault_dir,
        max_upload_bytes=cfg.evidence_max_upload_bytes,
    )
    app.state.osint_orchestrator = InvestigationOrchestrator(
        settings=cfg,
        db=db,
        vault=app.state.evidence_vault,
        http_client_factory=osint_http_client_factory,
        dns_resolver=osint_dns_resolver,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", cfg.csrf_header_name],
    )

    auth_hits: dict[str, deque[float]] = defaultdict(deque)

    def _prune_auth_hits(now: float) -> None:
        if len(auth_hits) <= cfg.rate_limit_max_tracked_ips:
            return
        stale = [ip for ip, win in auth_hits.items() if not win or now - win[-1] > 60.0]
        for ip in stale:
            auth_hits.pop(ip, None)
        while len(auth_hits) > cfg.rate_limit_max_tracked_ips:
            auth_hits.pop(next(iter(auth_hits)), None)

    @app.middleware("http")
    async def security_headers_and_rate_limit(request: Request, call_next) -> Response:
        rel_path = request.url.path
        if any(rel_path == f"{cfg.api_prefix}{suffix}" for suffix in _RATE_LIMITED_AUTH_PATHS):
            ip = get_client_ip(request)
            now = time.time()
            _prune_auth_hits(now)
            window = auth_hits[ip]
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= cfg.rate_limit_auth_per_minute:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many authentication requests. Please wait 1 minute."},
                )
            window.append(now)

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if not cfg.is_dev_like or request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    app.include_router(auth.router, prefix=cfg.api_prefix)
    app.include_router(admin.router, prefix=cfg.api_prefix)
    app.include_router(investigations.router, prefix=cfg.api_prefix)
    app.include_router(osint.router, prefix=cfg.api_prefix)

    @app.get(f"{cfg.api_prefix}/health", tags=["System"])
    def health() -> dict[str, Any]:
        db_status = db.ping()
        return {
            "status": "ok" if db_status.get("ok") else "degraded",
            "service": cfg.app_name,
            "phase": "2-osint-engine",
            "database_dialect": db_status.get("dialect"),
            "database_ok": bool(db_status.get("ok")),
        }

    # Serve compiled React/Vite bundle (frontend/dist) when built, keeping static/ fallback
    repo_root = Path(__file__).resolve().parents[2]
    dist_dir = repo_root / "frontend" / "dist"
    dist_index = dist_dir / "index.html"
    dist_assets = dist_dir / "assets"

    static_dir = Path(__file__).resolve().parent / "static"
    ui_index = static_dir / "index.html"

    if dist_assets.is_dir():
        app.mount("/assets", StaticFiles(directory=str(dist_assets)), name="frontend-assets")
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        if dist_index.is_file():
            return FileResponse(dist_index)
        if ui_index.exists():
            return FileResponse(ui_index)
        return {"service": cfg.app_name, "health": f"{cfg.api_prefix}/health"}

    return app


_default_app: Optional[FastAPI] = None


def __getattr__(name: str):
    """Lazily create `app` for `uvicorn app.main:app`."""
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
