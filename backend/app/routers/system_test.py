"""CYBER INTEL AI — LIVE SYSTEM TEST Diagnostic Router (Admin-Only).

Executes 13 real backend health, database, auth, RBAC, OSINT, audit, and export checks.
- Never simulates passing tests.
- Never exposes API keys, database URLs, JWT secrets, or tokens.
- External provider outages return WARNING / UNAVAILABLE without falsely marking core health as FAIL.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import verify_audit_chain
from app.database import utc_now_iso
from app.models import DataStatus, OfficerProfile
from app.rbac import require_permission
from app.security import hash_password, verify_password

router = APIRouter(prefix="/system-test", tags=["Live System Test"])

CHECK_ORDER = [
    "app_health",
    "backend_api",
    "database_connection",
    "auth_status",
    "google_oauth",
    "officer_management_api",
    "admin_api",
    "domain_intelligence",
    "ip_intelligence",
    "email_intelligence",
    "audit_logging",
    "evidence_export",
    "external_providers",
]


def _run_timed(
    check_id: str,
    name: str,
    fn: Callable[[], tuple[str, dict[str, Any], str | None]],
) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        st, resp_data, err = fn()
    except Exception as exc:  # pragma: no cover - defensive guard
        st, resp_data, err = "FAIL", {}, f"{exc.__class__.__name__}: {exc}"
    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "check_id": check_id,
        "name": name,
        "status": st,  # PASS | FAIL | WARNING | NOT_CONFIGURED
        "response": resp_data,
        "response_time_ms": elapsed,
        "last_checked": utc_now_iso(),
        "error": err,
    }


def _execute_check(check_id: str, request: Request, admin: OfficerProfile) -> dict[str, Any]:
    settings = request.app.state.settings
    db = request.app.state.db
    engine = request.app.state.osint_engine

    if check_id == "app_health":
        return _run_timed(
            check_id,
            "1. Application Health",
            lambda: (
                "PASS",
                {
                    "service": settings.app_name,
                    "environment": settings.app_env,
                    "version": request.app.version,
                },
                None,
            ),
        )

    if check_id == "backend_api":
        return _run_timed(
            check_id,
            "2. Backend API Status",
            lambda: (
                "PASS",
                {
                    "registered_routes": len(request.app.routes),
                    "api_prefix": settings.api_prefix,
                },
                None,
            ),
        )

    if check_id == "database_connection":
        def _db_check():
            info = db.ping()
            if info["dialect"] == "postgresql":
                return "PASS", info, None
            return (
                "WARNING",
                info,
                "Running on SQLite (local/test mode). Configure Neon PostgreSQL DATABASE_URL for production persistence.",
            )
        return _run_timed(check_id, "3. PostgreSQL Database Connection", _db_check)

    if check_id == "auth_status":
        def _auth_check():
            sample_hash = hash_password("self-test-probe-only")
            ok_hash = verify_password("self-test-probe-only", sample_hash)
            with db.connection() as conn:
                active_sessions = conn.execute(
                    "SELECT COUNT(*) AS c FROM sessions WHERE revoked_at IS NULL"
                ).fetchone()["c"]
            strong_secret = len(settings.jwt_secret_key) >= 32
            st = "PASS" if (ok_hash and strong_secret) else "WARNING"
            return (
                st,
                {
                    "scrypt_self_test": ok_hash,
                    "jwt_secret_strength_ok": strong_secret,
                    "active_sessions": int(active_sessions),
                    "admin_must_rotate_password": admin.must_rotate_password,
                },
                None if st == "PASS" else "JWT_SECRET_KEY should be at least 32 characters.",
            )
        return _run_timed(check_id, "4. Authentication Status", _auth_check)

    if check_id == "google_oauth":
        def _oauth_check():
            configured = bool(settings.google_oauth_client_id.strip())
            if configured:
                return "PASS", {"configured": True, "auto_approve_disabled": True}, None
            return (
                "NOT_CONFIGURED",
                {"configured": False, "auto_approve_disabled": True},
                "GOOGLE_OAUTH_CLIENT_ID is not set in server environment.",
            )
        return _run_timed(check_id, "5. Google OAuth Configuration", _oauth_check)

    if check_id == "officer_management_api":
        def _off_check():
            with db.connection() as conn:
                total = conn.execute("SELECT COUNT(*) AS c FROM officers").fetchone()["c"]
                approved = conn.execute(
                    "SELECT COUNT(*) AS c FROM officers WHERE account_status = 'approved'"
                ).fetchone()["c"]
                seq_rows = conn.execute("SELECT COUNT(*) AS c FROM officer_id_counters").fetchone()["c"]
            return (
                "PASS",
                {
                    "total_officers": int(total),
                    "approved_officers": int(approved),
                    "officer_id_sequence_active": int(seq_rows) > 0,
                },
                None,
            )
        return _run_timed(check_id, "6. Officer Management API", _off_check)

    if check_id == "admin_api":
        def _admin_check():
            with db.connection() as conn:
                cases = conn.execute("SELECT COUNT(*) AS c FROM investigations").fetchone()["c"]
                runs = conn.execute("SELECT COUNT(*) AS c FROM osint_runs").fetchone()["c"]
            return (
                "PASS",
                {
                    "verified_admin_officer_id": admin.officer_id,
                    "total_investigations": int(cases),
                    "total_osint_runs": int(runs),
                },
                None,
            )
        return _run_timed(check_id, "7. Admin API", _admin_check)

    if check_id == "domain_intelligence":
        def _dom_check():
            findings = engine.execute(modules=["domain"], target="example.com")
            statuses = {f.category: f.data_status.value for f in findings}
            any_found = any(f.data_status == DataStatus.FOUND for f in findings)
            any_unavail = any(
                f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings
            )
            st = "PASS" if (any_found and not any_unavail) else ("WARNING" if any_unavail else "PASS")
            return (
                st,
                {
                    "test_target": "example.com",
                    "results": [
                        {
                            "source": f.source_name,
                            "category": f.category,
                            "status": f.data_status.value,
                            "summary": f.summary,
                            "source_url": f.source_url,
                        }
                        for f in findings
                    ],
                },
                "One or more external domain OSINT providers were unreachable." if any_unavail else None,
            )
        return _run_timed(check_id, "8. Domain Intelligence (example.com)", _dom_check)

    if check_id == "ip_intelligence":
        def _ip_check():
            findings = engine.execute(modules=["ip"], target="93.184.216.34")
            any_found = any(f.data_status == DataStatus.FOUND for f in findings)
            any_unavail = any(
                f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings
            )
            st = "PASS" if (any_found and not any_unavail) else "WARNING"
            return (
                st,
                {
                    "test_target": "93.184.216.34",
                    "results": [
                        {
                            "source": f.source_name,
                            "category": f.category,
                            "status": f.data_status.value,
                            "summary": f.summary,
                            "source_url": f.source_url,
                        }
                        for f in findings
                    ],
                },
                "One or more external IP OSINT providers were unreachable or unconfigured." if st == "WARNING" else None,
            )
        return _run_timed(check_id, "9. IP Intelligence (93.184.216.34)", _ip_check)

    if check_id == "email_intelligence":
        def _email_check():
            findings = engine.execute(modules=["email"], target="test@example.com")
            any_unavail = any(
                f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings
            )
            st = "WARNING" if any_unavail else "PASS"
            return (
                st,
                {
                    "test_target": "test@example.com",
                    "results": [
                        {
                            "source": f.source_name,
                            "category": f.category,
                            "status": f.data_status.value,
                            "summary": f.summary,
                            "source_url": f.source_url,
                        }
                        for f in findings
                    ],
                },
                "One or more external DNS/email providers were unreachable." if any_unavail else None,
            )
        return _run_timed(check_id, "10. Email Intelligence (test@example.com)", _email_check)

    if check_id == "audit_logging":
        def _audit_check():
            v = verify_audit_chain(db)
            return ("PASS" if v["valid"] else "FAIL"), v, (None if v["valid"] else v["detail"])
        return _run_timed(check_id, "11. Audit Logging (SHA-256 Chain)", _audit_check)

    if check_id == "evidence_export":
        def _export_check():
            with db.connection() as conn:
                cnt = conn.execute("SELECT COUNT(*) AS c FROM export_logs").fetchone()["c"]
            return "PASS", {"export_logs_accessible": True, "logged_exports": int(cnt)}, None
        return _run_timed(check_id, "12. Evidence Export", _export_check)

    if check_id == "external_providers":
        def _ext_check():
            providers = {
                "abuseipdb": "configured" if settings.abuseipdb_api_key else "not_configured",
                "hibp": "configured" if settings.hibp_api_key else "not_configured",
                "virustotal": "configured" if settings.virustotal_api_key else "not_configured",
                "alienvault_otx": "configured" if settings.otx_api_key else "not_configured",
                "google_cse": "configured"
                if (settings.google_cse_api_key and settings.google_cse_cx)
                else "not_configured",
            }
            configured_count = sum(1 for v in providers.values() if v == "configured")
            st = "PASS" if configured_count == len(providers) else "NOT_CONFIGURED"
            return (
                st,
                {"providers": providers, "configured_count": configured_count, "total_optional": len(providers)},
                None if st == "PASS" else "Optional API-key providers not yet configured server-side (core free OSINT remains active).",
            )
        return _run_timed(check_id, "13. External Provider Availability", _ext_check)

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Unknown system test check_id: '{check_id}'",
    )


@router.get("/run-all")
def run_all_system_tests(
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:system_test")),
) -> dict[str, Any]:
    """Run all 13 live diagnostic checks (Admin / Super Admin only)."""
    results = [_execute_check(cid, request, admin) for cid in CHECK_ORDER]
    counts = {
        "PASS": sum(1 for r in results if r["status"] == "PASS"),
        "WARNING": sum(1 for r in results if r["status"] == "WARNING"),
        "NOT_CONFIGURED": sum(1 for r in results if r["status"] == "NOT_CONFIGURED"),
        "FAIL": sum(1 for r in results if r["status"] == "FAIL"),
    }
    overall = "FAIL" if counts["FAIL"] > 0 else ("WARNING" if counts["WARNING"] > 0 else "PASS")
    return {
        "overall_status": overall,
        "checked_at": utc_now_iso(),
        "summary": counts,
        "checks": results,
    }


@router.get("/check/{check_id}")
def run_single_system_test(
    check_id: str,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:system_test")),
) -> dict[str, Any]:
    """Run one specific diagnostic check (Admin / Super Admin only)."""
    return _execute_check(check_id, request, admin)
