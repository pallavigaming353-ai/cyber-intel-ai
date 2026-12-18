"""Advanced Intelligence Engine API Router.

Endpoints:
  - POST /api/v1/intel/plan                    — Preview typed multi-tool execution plan
  - POST /api/v1/intel/investigate             — Run multi-tool orchestrated investigation
  - GET  /api/v1/intel/jobs                    — List cell-scoped/officer-scoped jobs
  - GET  /api/v1/intel/jobs/{job_id}           — Inspect full job, tasks, evidence & report (Cell/HQ isolated)
  - POST /api/v1/intel/jobs/{job_id}/cancel    — Cancel a running/queued job
  - GET  /api/v1/intel/graph                   — Query Cell-isolated persistent Knowledge Graph
  - GET  /api/v1/intel/graph/stix              — Export Cell-isolated STIX 2.1 bundle for OpenCTI sync
  - GET  /api/v1/intel/workers/health          — Honest health checks for P0/P1 engines & workers
  - POST /api/v1/intel/active-authorisations   — Issue explicit time-bounded active scan authorisation
  - GET  /api/v1/intel/active-authorisations   — List active scan authorisations for caller's scope
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.audit import record_audit_event
from app.database import utc_now_iso
from app.intel.workers import validate_external_target_not_private
from app.models import OfficerProfile, Role
from app.osint.base import SSRFBlockedError
from app.osint.engine import RateLimitExceededError
from app.rbac import get_client_ip, require_approved_officer, require_permission

router = APIRouter(prefix="/intel", tags=["Advanced Intelligence Engine"])


class IntelPlanRequest(BaseModel):
    target_value: str = Field(min_length=2, max_length=512)
    identifier_type: Optional[str] = None
    modules: Optional[list[str]] = None
    execution_mode: Literal["passive", "authorised_active"] = "passive"


class IntelInvestigateRequest(BaseModel):
    target_value: str = Field(min_length=2, max_length=512)
    identifier_type: Optional[str] = None
    modules: Optional[list[str]] = None
    execution_mode: Literal["passive", "authorised_active"] = "passive"
    case_id: Optional[str] = Field(default=None, max_length=64)
    approved_templates: Optional[list[str]] = None


class ActiveScanAuthorisationRequest(BaseModel):
    target_host: str = Field(min_length=2, max_length=255)
    target_type: Literal["domain", "ip", "url"] = "domain"
    lawful_authority_ref: str = Field(min_length=4, max_length=200)
    approved_templates: list[str] = Field(default_factory=list)
    expires_in_hours: int = Field(default=24, ge=1, le=168)


def _parse_utc_dt(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    if isinstance(raw, datetime):
        dt = raw
    else:
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _job_matches_inspection_scope(req_row: Any, job_row: Any) -> bool:
    """Strictly verify that a Cyber Cell intelligence job falls within the approved HQ inspection scope."""
    scope_type = str(req_row["scope_type"] or "").strip()
    try:
        scope = json.loads(req_row["scope_json"] or "{}")
    except ValueError:
        return False
    if not isinstance(scope, dict):
        return False

    search_ids = {str(s).strip() for s in (scope.get("search_ids") or []) if str(s).strip()}
    officer_ids = {str(o).strip() for o in (scope.get("officer_ids") or []) if str(o).strip()}
    date_from = _parse_utc_dt(scope.get("date_from"))
    date_to = _parse_utc_dt(scope.get("date_to"))

    job_search_id = str(job_row["search_id"] or "").strip()
    job_officer_id = str(job_row["officer_id"] or "").strip()
    job_created = _parse_utc_dt(job_row["created_at"])

    def _within_dates() -> bool:
        if date_from is None and date_to is None:
            return True
        if job_created is None:
            return False
        if date_from is not None and job_created < date_from:
            return False
        if date_to is not None and job_created > date_to:
            return False
        return True

    if scope_type == "search_ids":
        return bool(search_ids) and job_search_id in search_ids
    if scope_type == "officer_history":
        return bool(officer_ids) and job_officer_id in officer_ids and _within_dates()
    if scope_type == "date_range":
        if date_from is None and date_to is None:
            return False
        return _within_dates()
    if scope_type == "findings":
        if not (search_ids or officer_ids or date_from is not None or date_to is not None):
            return False
        if search_ids and job_search_id not in search_ids:
            return False
        if officer_ids and job_officer_id not in officer_ids:
            return False
        return _within_dates()
    return False


def _find_matching_hq_inspection(conn: Any, officer: OfficerProfile, job_row: Any) -> Optional[str]:
    """Return approved, non-expired, in-scope HQ inspection request_id for job_row, or None."""
    target_cell_id = job_row["cyber_cell_id"]
    if not target_cell_id or officer.role not in (Role.HQ_ADMIN, Role.SUPER_ADMIN):
        return None
    now = datetime.now(timezone.utc)
    rows = conn.execute(
        """
        SELECT request_id, scope_type, scope_json, access_expires_at
        FROM hq_inspection_requests
        WHERE hq_requester_user_id = ? AND target_cell_id = ? AND status = 'approved'
        ORDER BY created_at DESC
        """,
        (officer.id, target_cell_id),
    ).fetchall()
    for r in rows:
        exp_dt = _parse_utc_dt(r["access_expires_at"])
        if exp_dt is None or exp_dt <= now:
            continue
        if _job_matches_inspection_scope(r, job_row):
            return str(r["request_id"])
    return None


def _can_view_job(conn: Any, officer: OfficerProfile, job_row: Any) -> tuple[bool, Optional[str]]:
    if job_row["officer_user_id"] == officer.id:
        return True, None
    job_cell = job_row["cyber_cell_id"]
    if officer.role == Role.CELL_ADMIN and officer.cyber_cell_id and officer.cyber_cell_id == job_cell:
        return True, None
    if officer.role in (Role.HQ_ADMIN, Role.SUPER_ADMIN):
        if job_cell is None:
            return True, None
        req_id = _find_matching_hq_inspection(conn, officer, job_row)
        if req_id is not None:
            return True, req_id
    return False, None


def _can_cancel_job(officer: OfficerProfile, job_row: Any) -> bool:
    """Only the job owner, their Cell Admin, or HQ Admin on HQ's own jobs may cancel a job.
    Read-only HQ inspection grants NEVER authorise cancelling a Cyber Cell's job.
    """
    if job_row["officer_user_id"] == officer.id:
        return True
    job_cell = job_row["cyber_cell_id"]
    if officer.role == Role.CELL_ADMIN and officer.cyber_cell_id and officer.cyber_cell_id == job_cell:
        return True
    if officer.role in (Role.HQ_ADMIN, Role.SUPER_ADMIN) and job_cell is None:
        return True
    return False


@router.post("/plan")
def plan_intelligence_investigation(
    payload: IntelPlanRequest,
    request: Request,
    _officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    orch = request.app.state.intel_orchestrator
    try:
        return orch.build_plan(
            target_value=payload.target_value,
            identifier_type=payload.identifier_type,
            requested_tools=payload.modules,
            execution_mode=payload.execution_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/investigate")
def run_intelligence_investigation(
    payload: IntelInvestigateRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("osint:run")),
) -> dict[str, Any]:
    db = request.app.state.db
    osint_engine = request.app.state.osint_engine
    orch = request.app.state.intel_orchestrator
    ip = get_client_ip(request)

    try:
        osint_engine.check_rate_limit(officer.officer_id or officer.id)
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc

    associated_case_id = (payload.case_id or "").strip() or None
    if associated_case_id is not None:
        with db.connection() as conn:
            case_row = conn.execute(
                "SELECT * FROM investigations WHERE case_id = ?", (associated_case_id,)
            ).fetchone()
            if not case_row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Associated investigation case not found.",
                )
            shared_with = json.loads(case_row["shared_with_json"] or "[]")
            can_access = (
                case_row["owner_user_id"] == officer.id
                or officer.id in shared_with
                or "investigations:read_all" in officer.permissions
            )
            if not can_access:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied: you are not authorised to associate jobs with this investigation.",
                )

    try:
        return orch.execute_investigation(
            officer=officer,
            target_value=payload.target_value,
            identifier_type=payload.identifier_type,
            requested_tools=payload.modules,
            execution_mode=payload.execution_mode,
            case_id=associated_case_id,
            requested_templates=payload.approved_templates,
            ip_address=ip,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/jobs")
def list_intelligence_jobs(
    request: Request,
    limit: int = Query(default=30, ge=1, le=100),
    officer: OfficerProfile = Depends(require_approved_officer),
) -> list[dict[str, Any]]:
    db = request.app.state.db
    with db.connection() as conn:
        if officer.role == Role.CELL_ADMIN and officer.cyber_cell_id:
            rows = conn.execute(
                "SELECT * FROM intelligence_jobs WHERE cyber_cell_id = ? ORDER BY created_at DESC LIMIT ?",
                (officer.cyber_cell_id, limit),
            ).fetchall()
        elif officer.role in (Role.HQ_ADMIN, Role.SUPER_ADMIN):
            # HQ sees only HQ's own operational jobs by default (Cell jobs require explicit inspection)
            rows = conn.execute(
                "SELECT * FROM intelligence_jobs WHERE cyber_cell_id IS NULL ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM intelligence_jobs WHERE officer_user_id = ? ORDER BY created_at DESC LIMIT ?",
                (officer.id, limit),
            ).fetchall()

    return [
        {
            "job_id": r["job_id"],
            "search_id": r["search_id"],
            "officer_id": r["officer_id"],
            "cyber_cell_id": r["cyber_cell_id"],
            "case_id": r["case_id"],
            "identifier_type": r["identifier_type"],
            "masked_target": r["masked_target"],
            "execution_mode": r["execution_mode"],
            "status": r["status"],
            "evidence_count": r["evidence_count"],
            "relationships_count": r["relationships_count"],
            "contradictions_count": r["contradictions_count"],
            "created_at": str(r["created_at"]),
            "completed_at": str(r["completed_at"]) if r["completed_at"] else None,
        }
        for r in rows
    ]


@router.get("/jobs/{job_id}")
def get_intelligence_job(
    job_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    db = request.app.state.db
    ip = get_client_ip(request)
    with db.connection() as conn:
        job_row = conn.execute(
            "SELECT * FROM intelligence_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
        if not job_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Intelligence job not found.")

        allowed, hq_inspection_request_id = _can_view_job(conn, officer, job_row)
        if not allowed:
            record_audit_event(
                conn,
                action="intel.unauthorized_job_access_blocked",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="intelligence_job",
                target_id=job_id,
                ip_address=ip,
                details={
                    "target_cell_id": job_row["cyber_cell_id"],
                    "requester_cell_id": officer.cyber_cell_id,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: job belongs to another officer or Cyber Cell without an approved in-scope HQ inspection.",
            )

        if hq_inspection_request_id is not None:
            access_log_id = f"IAL-{uuid.uuid4().hex[:12].upper()}"
            now_iso = utc_now_iso()
            conn.execute(
                """
                INSERT INTO hq_inspection_access_logs (
                    access_log_id, request_id, hq_user_id, hq_officer_id, target_cell_id,
                    action, search_ids_json, records_count, ip_address, accessed_at
                ) VALUES (?, ?, ?, ?, ?, 'records_viewed', ?, 1, ?, ?)
                """,
                (
                    access_log_id,
                    hq_inspection_request_id,
                    officer.id,
                    officer.officer_id or "",
                    job_row["cyber_cell_id"],
                    json.dumps([job_row["search_id"]]),
                    ip,
                    now_iso,
                ),
            )
            record_audit_event(
                conn,
                action="hq_inspection.intel_job_viewed",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="info",
                target_type="intelligence_job",
                target_id=job_id,
                ip_address=ip,
                details={
                    "request_id": hq_inspection_request_id,
                    "access_log_id": access_log_id,
                    "target_cell_id": job_row["cyber_cell_id"],
                    "search_id": job_row["search_id"],
                },
            )

        task_rows = conn.execute(
            "SELECT * FROM intelligence_job_tasks WHERE job_id = ? ORDER BY task_id ASC",
            (job_id,),
        ).fetchall()
        ev_rows = conn.execute(
            "SELECT * FROM normalized_evidence WHERE job_id = ? ORDER BY collected_at ASC",
            (job_id,),
        ).fetchall()

    return {
        "job_id": job_row["job_id"],
        "search_id": job_row["search_id"],
        "officer_id": job_row["officer_id"],
        "cyber_cell_id": job_row["cyber_cell_id"],
        "case_id": job_row["case_id"],
        "identifier_type": job_row["identifier_type"],
        "masked_target": job_row["masked_target"],
        "execution_mode": job_row["execution_mode"],
        "status": job_row["status"],
        "execution_plan": json.loads(job_row["execution_plan_json"] or "{}"),
        "tasks": [
            {
                "task_id": t["task_id"],
                "tool_name": t["tool_name"],
                "worker_type": t["worker_type"],
                "status": t["status"],
                "attempts": t["attempts"],
                "duration_ms": t["duration_ms"],
                "findings_count": t["findings_count"],
                "error_message": t["error_message"],
            }
            for t in task_rows
        ],
        "evidence": [
            {
                "evidence_id": e["evidence_id"],
                "search_id": e["search_id"],
                "case_id": e["case_id"],
                "cyber_cell_id": e["cyber_cell_id"],
                "officer_id": e["officer_id"],
                "source_tool": e["source_tool"],
                "source_type": e["source_type"],
                "source_url": e["source_url"],
                "target_identifier": e["target_identifier"],
                "target_type": e["target_type"],
                "observed_entity_type": e["observed_entity_type"],
                "observed_entity_value": e["observed_entity_value"],
                "finding_summary": e["finding_summary"],
                "raw_reference_hash": e["raw_reference_hash"],
                "collected_at": str(e["collected_at"]),
                "event_timestamp": str(e["event_timestamp"]) if e["event_timestamp"] else None,
                "confidence_score": float(e["confidence_score"]),
                "verification_status": e["verification_status"],
                "classification": e["classification"],
                "false_positive_risk": e["false_positive_risk"],
                "contradiction_flags": json.loads(e["contradiction_flags_json"] or "[]"),
                "metadata": json.loads(e["metadata_json"] or "{}"),
            }
            for e in ev_rows
        ],
        "report": json.loads(job_row["report_json"] or "{}"),
        "created_at": str(job_row["created_at"]),
        "completed_at": str(job_row["completed_at"]) if job_row["completed_at"] else None,
    }


@router.post("/jobs/{job_id}/cancel")
def cancel_intelligence_job(
    job_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    db = request.app.state.db
    orch = request.app.state.intel_orchestrator
    with db.connection() as conn:
        job_row = conn.execute(
            "SELECT * FROM intelligence_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
        if not job_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Intelligence job not found.")
        if not _can_cancel_job(officer, job_row):
            record_audit_event(
                conn,
                action="intel.unauthorized_job_cancel_blocked",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="intelligence_job",
                target_id=job_id,
                ip_address=get_client_ip(request),
                details={
                    "target_cell_id": job_row["cyber_cell_id"],
                    "requester_cell_id": officer.cyber_cell_id,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: only the owning officer or their Cell Admin may cancel this job.",
            )
    cancelled = orch.cancel_job(job_id)
    return {"job_id": job_id, "cancelled": cancelled}


@router.get("/graph")
def query_knowledge_graph(
    request: Request,
    entity_value: Optional[str] = Query(default=None),
    entity_type: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Query persistent Knowledge Graph strictly isolated to the officer's Cyber Cell."""
    orch = request.app.state.intel_orchestrator
    return orch.kg.query_cell_graph(
        cyber_cell_id=officer.cyber_cell_id,
        entity_value=entity_value,
        entity_type=entity_type,
        limit=limit,
    )


@router.get("/graph/stix")
def export_knowledge_graph_stix(
    request: Request,
    entity_value: Optional[str] = Query(default=None),
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Export Cell-isolated Knowledge Graph as a STIX 2.1 bundle for OpenCTI sync."""
    orch = request.app.state.intel_orchestrator
    return orch.kg.export_stix_bundle(
        cyber_cell_id=officer.cyber_cell_id,
        entity_value=entity_value,
    )


@router.get("/workers/health")
def get_workers_health(
    request: Request,
    _officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    orch = request.app.state.intel_orchestrator
    workers = orch.list_worker_health()
    return {
        "checked_at": utc_now_iso(),
        "active_assessment_enabled": request.app.state.settings.active_assessment_enabled,
        "workers": workers,
    }


@router.post("/active-authorisations", status_code=status.HTTP_201_CREATED)
def create_active_scan_authorisation(
    payload: ActiveScanAuthorisationRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Create an explicit, time-bounded target authorisation required before Nuclei active assessment."""
    if officer.role not in (Role.SUPER_ADMIN, Role.HQ_ADMIN, Role.CELL_ADMIN, Role.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only Cell Admin, HQ Admin, or Super Admin may issue active-assessment authorisations.",
        )

    try:
        safe_host = validate_external_target_not_private(payload.target_type, payload.target_host)
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot authorise private, loopback, or internal target: {exc}",
        ) from exc

    settings = request.app.state.settings
    approved_pool = set(settings.active_scan_approved_templates)
    templates = payload.approved_templates or sorted(approved_pool)
    disallowed = [t for t in templates if t not in approved_pool]
    if disallowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Disallowed templates requested: {disallowed}. Server-approved: {sorted(approved_pool)}",
        )

    auth_id = f"AUTH-{uuid.uuid4().hex[:10].upper()}"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires_at = (now + timedelta(hours=payload.expires_in_hours)).isoformat()

    db = request.app.state.db
    with db.connection() as conn:
        conn.execute(
            """
            INSERT INTO active_scan_authorisations (
                auth_id, cyber_cell_id, target_host, target_type,
                authorised_by_user_id, authorised_by_officer_id,
                lawful_authority_ref, approved_templates_json, expires_at, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
            """,
            (
                auth_id,
                officer.cyber_cell_id,
                safe_host.lower(),
                payload.target_type,
                officer.id,
                officer.officer_id or "",
                payload.lawful_authority_ref.strip(),
                json.dumps(templates),
                expires_at,
                now.isoformat(),
            ),
        )
        record_audit_event(
            conn,
            action="intel.active_scan_authorised",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="warning",
            target_type="active_scan_authorisation",
            target_id=auth_id,
            ip_address=get_client_ip(request),
            details={
                "target_host": safe_host.lower(),
                "cyber_cell_id": officer.cyber_cell_id,
                "lawful_authority_ref": payload.lawful_authority_ref.strip(),
                "approved_templates": templates,
                "expires_at": expires_at,
            },
        )

    return {
        "auth_id": auth_id,
        "cyber_cell_id": officer.cyber_cell_id,
        "target_host": safe_host.lower(),
        "target_type": payload.target_type,
        "lawful_authority_ref": payload.lawful_authority_ref.strip(),
        "approved_templates": templates,
        "expires_at": expires_at,
        "status": "active",
    }


@router.get("/active-authorisations")
def list_active_scan_authorisations(
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> list[dict[str, Any]]:
    db = request.app.state.db
    with db.connection() as conn:
        if officer.cyber_cell_id is None:
            rows = conn.execute(
                "SELECT * FROM active_scan_authorisations WHERE cyber_cell_id IS NULL ORDER BY created_at DESC LIMIT 50"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM active_scan_authorisations WHERE cyber_cell_id = ? ORDER BY created_at DESC LIMIT 50",
                (officer.cyber_cell_id,),
            ).fetchall()
    return [
        {
            "auth_id": r["auth_id"],
            "cyber_cell_id": r["cyber_cell_id"],
            "target_host": r["target_host"],
            "target_type": r["target_type"],
            "authorised_by_officer_id": r["authorised_by_officer_id"],
            "lawful_authority_ref": r["lawful_authority_ref"],
            "approved_templates": json.loads(r["approved_templates_json"] or "[]"),
            "expires_at": str(r["expires_at"]),
            "status": r["status"],
        }
        for r in rows
    ]
