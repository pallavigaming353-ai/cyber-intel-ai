"""CYBER INTEL AI — FastAPI Application Entrypoint (Phases 1–4 + Advanced Intelligence Engine)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Callable, Optional

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from app.audit import record_audit_event
from app.config import Settings, get_settings
from app.database import Database
from app.intel.orchestrator import IntelligenceOrchestrator
from app.osint.engine import OSINTOrchestrator
from app.routers import admin, auth, intelligence, investigations, org_governance, osint, system_test
from app.security import GoogleVerifierFn, verify_google_id_token


def create_app(
    settings: Optional[Settings] = None,
    google_verifier: Optional[GoogleVerifierFn] = None,
    osint_http_client_factory: Optional[Callable[[], httpx.Client]] = None,
    worker_http_client_factory: Optional[Callable[[], httpx.Client]] = None,
    intel_dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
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
                details={"email": bootstrapped["email"], "must_rotate_password": True},
            )

    app = FastAPI(
        title=cfg.app_name,
        description="One Platform. Multiple Intelligence Sources. Smarter Investigations.",
        version="0.4.0-intelligence-engine",
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.google_verifier = google_verifier or verify_google_id_token
    app.state.osint_engine = OSINTOrchestrator(
        cfg, http_client_factory=osint_http_client_factory
    )
    app.state.intel_orchestrator = IntelligenceOrchestrator(
        cfg,
        db,
        app.state.osint_engine,
        worker_http_client_factory=worker_http_client_factory,
        dns_resolver=intel_dns_resolver,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    auth_hits: dict[str, deque[float]] = defaultdict(deque)

    @app.middleware("http")
    async def security_headers_and_rate_limit(request: Request, call_next) -> Response:
        if request.url.path.startswith(f"{cfg.api_prefix}/auth/"):
            ip = request.client.host if request.client else "unknown"
            now = time.time()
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
        response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(auth.router, prefix=cfg.api_prefix)
    app.include_router(admin.router, prefix=cfg.api_prefix)
    app.include_router(investigations.router, prefix=cfg.api_prefix)
    app.include_router(osint.router, prefix=cfg.api_prefix)
    app.include_router(org_governance.router, prefix=cfg.api_prefix)
    app.include_router(intelligence.router, prefix=cfg.api_prefix)
    app.include_router(system_test.router, prefix=cfg.api_prefix)

    @app.get(f"{cfg.api_prefix}/health", tags=["System"])
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": cfg.app_name,
            "environment": cfg.app_env,
            "database_dialect": db.dialect,
            "phase": "4-intelligence-engine",
        }

    ui_index = Path(__file__).resolve().parent / "static" / "index.html"

    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        if ui_index.exists():
            return FileResponse(ui_index)
        return {"service": cfg.app_name, "docs": "/docs", "health": f"{cfg.api_prefix}/health"}

    return app


_default_app: Optional[FastAPI] = None


def __getattr__(name: str):
    """Lazily build module-level `app` for `uvicorn app.main:app` without running
    default-env bootstrap during `from app.main import create_app` imports."""
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
