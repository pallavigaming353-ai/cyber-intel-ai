"""Phase 3 OSINT Execution & Module Catalog API endpoints."""

from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import record_audit_event
from app.database import utc_now_iso
from app.models import (
    DataStatus,
    OSINTFindingRecord,
    OSINTRunResponse,
    OfficerProfile,
    RunOSINTRequest,
)
from app.osint.engine import RateLimitExceededError
from app.rbac import get_client_ip, require_approved_officer, require_permission

router = APIRouter(tags=["OSINT Intelligence Engine"])


@router.get("/osint/modules")
def list_osint_modules(
    request: Request,
    _officer: OfficerProfile = Depends(require_approved_officer),
) -> list[dict[str, Any]]:
    """Return available OSINT modules, live vs adapter-ready status, and compliance notices."""
    return request.app.state.osint_engine.list_modules()


@router.post("/investigations/{case_id}/osint/run", response_model=OSINTRunResponse)
def run_case_osint(
    case_id: str,
    payload: RunOSINTRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("osint:run")),
) -> OSINTRunResponse:
    """Execute selected lawful OSINT modules within an authorised investigation case."""
    db = request.app.state.db
    engine = request.app.state.osint_engine
    ip = get_client_ip(request)

    with db.connection() as conn:
        case_row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

        shared_with = json.loads(case_row["shared_with_json"] or "[]")
        can_access = (
            case_row["owner_user_id"] == officer.id
            or officer.id in shared_with
            or "investigations:read_all" in officer.permissions
        )
        if not can_access:
            record_audit_event(
                conn,
                action="osint.unauthorized_case_run_blocked",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="investigation",
                target_id=case_id,
                ip_address=ip,
                details={"owner_officer_id": case_row["owner_officer_id"]},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you are not assigned to this investigation.",
            )

    # Rate-limiting & burst-search suspicious activity detection
    try:
        recent_count, is_burst = engine.check_rate_limit(officer.officer_id or officer.id)
    except RateLimitExceededError as exc:
        with db.connection() as conn:
            record_audit_event(
                conn,
                action="osint.rate_limit_exceeded",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="investigation",
                target_id=case_id,
                ip_address=ip,
                details={"reason": str(exc)},
            )
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc

    target_value = (payload.identifier_value or case_row["identifier_value"]).strip()
    purpose = (payload.search_purpose or case_row["lawful_purpose"]).strip()
    mod_names = [m.value for m in payload.modules]

    try:
        findings = engine.execute(modules=mod_names, target=target_value)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    run_id = f"RUN-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now_iso()
    sources_consulted = sorted({f.source_name for f in findings})
    any_unavailable = any(
        f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings
    )
    all_unavailable = all(
        f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings
    )
    run_status = "failed" if all_unavailable else ("partial" if any_unavailable else "completed")

    stored_findings: list[OSINTFindingRecord] = []
    with db.connection() as conn:
        conn.execute(
            """
            INSERT INTO osint_runs (
                run_id, case_id, officer_user_id, officer_id,
                identifier_type, identifier_value, lawful_purpose,
                modules_requested_json, sources_consulted_json,
                findings_count, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                case_id,
                officer.id,
                officer.officer_id,
                case_row["identifier_type"],
                target_value,
                purpose,
                json.dumps(mod_names),
                json.dumps(sources_consulted),
                len(findings),
                run_status,
                now,
            ),
        )
        for f in findings:
            fid = f"FND-{uuid.uuid4().hex[:12].upper()}"
            conn.execute(
                """
                INSERT INTO osint_findings (
                    finding_id, run_id, case_id, officer_id, module, category,
                    source_name, source_url, collected_at, data_status,
                    confidence, verification_status, summary, data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fid,
                    run_id,
                    case_id,
                    officer.officer_id,
                    f.module,
                    f.category,
                    f.source_name,
                    f.source_url,
                    f.collected_at,
                    f.data_status.value,
                    f.confidence,
                    f.verification_status,
                    f.summary,
                    json.dumps(f.data, sort_keys=True),
                ),
            )
            stored_findings.append(
                OSINTFindingRecord(
                    finding_id=fid,
                    run_id=run_id,
                    case_id=case_id,
                    officer_id=officer.officer_id or "",
                    module=f.module,
                    category=f.category,
                    source_name=f.source_name,
                    source_url=f.source_url,
                    collected_at=f.collected_at,
                    data_status=f.data_status,
                    confidence=f.confidence,
                    verification_status=f.verification_status,
                    summary=f.summary,
                    data=f.data,
                )
            )

        conn.execute(
            "UPDATE investigations SET status = 'in_progress', updated_at = ? WHERE case_id = ?",
            (now, case_id),
        )

        record_audit_event(
            conn,
            action="osint.search_executed",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="investigation",
            target_id=case_id,
            ip_address=ip,
            details={
                "run_id": run_id,
                "modules": mod_names,
                "sources_consulted": sources_consulted,
                "findings_count": len(findings),
                "run_status": run_status,
                "lawful_purpose": purpose,
            },
        )

        if is_burst:
            record_audit_event(
                conn,
                action="security.suspicious_burst_searches",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="officer",
                target_id=officer.id,
                ip_address=ip,
                details={
                    "queries_last_60s": recent_count,
                    "case_id": case_id,
                    "run_id": run_id,
                },
            )

    return OSINTRunResponse(
        run_id=run_id,
        case_id=case_id,
        officer_id=officer.officer_id or "",
        identifier_value=target_value,
        lawful_purpose=purpose,
        modules_requested=mod_names,
        sources_consulted=sources_consulted,
        status=run_status,
        created_at=now,
        findings=stored_findings,
    )
