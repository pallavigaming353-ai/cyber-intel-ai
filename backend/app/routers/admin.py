"""Complete Phase 2 Admin Control Panel APIs.

Provides:
  1. Overview dashboard (officers, approvals, searches total/today, exports, security alerts)
  2. Officer management & unique Officer ID search
  3. Registration approval & rejection
  4. Department & role management
  5. Complete investigation monitoring
  6. Officer-wise search history
  7. Case-wise investigation history
  8. Security alerts & suspicious activity monitoring
  9. Report download & export activity logs
 10. Account suspension & immediate session revocation
 11. Tamper-evident audit log viewer & SHA-256 chain verification
 12. Admin activity history
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.audit import normalize_audit_timestamp, record_audit_event, verify_audit_chain
from app.database import utc_now_iso
from app.models import (
    AccountStatus,
    ApprovalStatus,
    ApproveOfficerRequest,
    AuditVerifyResponse,
    OfficerProfile,
    ROLE_DEFAULT_PERMISSIONS,
    RejectOfficerRequest,
    Role,
    SuspendOfficerRequest,
    UpdateRoleRequest,
)
from app.rbac import get_client_ip, require_permission, row_to_officer_profile

router = APIRouter(prefix="/admin", tags=["Admin Control Panel"])


@router.get("/overview")
def admin_overview(
    request: Request,
    _admin: OfficerProfile = Depends(require_permission("admin:overview")),
) -> dict[str, Any]:
    """Return real-time operational, OSINT search, export, and security metrics."""
    db = request.app.state.db
    day_start_dt = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    day_end_dt = day_start_dt + timedelta(days=1)
    day_start_iso = day_start_dt.isoformat()
    day_end_iso = day_end_dt.isoformat()

    with db.connection() as conn:
        counts = conn.execute(
            """
            SELECT
                COUNT(*) AS total_officers,
                SUM(CASE WHEN account_status = 'approved' THEN 1 ELSE 0 END) AS approved_officers,
                SUM(CASE WHEN account_status = 'pending' THEN 1 ELSE 0 END) AS pending_approvals,
                SUM(CASE WHEN account_status = 'suspended' THEN 1 ELSE 0 END) AS suspended_accounts,
                SUM(CASE WHEN account_status = 'rejected' THEN 1 ELSE 0 END) AS rejected_accounts
            FROM officers
            """
        ).fetchone()
        inv_count = conn.execute("SELECT COUNT(*) AS c FROM investigations").fetchone()["c"]
        searches_total = conn.execute("SELECT COUNT(*) AS c FROM osint_runs").fetchone()["c"]
        searches_today = conn.execute(
            "SELECT COUNT(*) AS c FROM osint_runs WHERE created_at >= ? AND created_at < ?",
            (day_start_iso, day_end_iso),
        ).fetchone()["c"]
        exports_total = conn.execute("SELECT COUNT(*) AS c FROM export_logs").fetchone()["c"]
        active_sessions = conn.execute(
            "SELECT COUNT(*) AS c FROM sessions WHERE revoked_at IS NULL"
        ).fetchone()["c"]
        security_alerts = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE severity = 'security_alert'"
        ).fetchone()["c"]
        recent_activity = conn.execute(
            """
            SELECT seq, event_id, timestamp, actor_officer_id, actor_role, action, severity, target_type, target_id
            FROM audit_logs
            ORDER BY seq DESC
            LIMIT 12
            """
        ).fetchall()

    return {
        "total_officers": int(counts["total_officers"] or 0),
        "approved_officers": int(counts["approved_officers"] or 0),
        "pending_approvals": int(counts["pending_approvals"] or 0),
        "suspended_accounts": int(counts["suspended_accounts"] or 0),
        "rejected_accounts": int(counts["rejected_accounts"] or 0),
        "total_investigations": int(inv_count),
        "searches_performed": int(searches_total),
        "searches_today": int(searches_today),
        "total_exports": int(exports_total),
        "active_sessions": int(active_sessions),
        "security_alerts": int(security_alerts),
        "recent_activity": [dict(r) for r in recent_activity],
    }


@router.get("/officers", response_model=list[OfficerProfile])
def list_officers(
    request: Request,
    search: Optional[str] = Query(default=None, description="Search by Officer ID, name, or email"),
    account_status: Optional[AccountStatus] = Query(default=None),
    department: Optional[str] = Query(default=None),
    _admin: OfficerProfile = Depends(require_permission("admin:officers:read")),
) -> list[OfficerProfile]:
    """List and filter registered officers."""
    db = request.app.state.db
    clauses = []
    params: list[Any] = []

    if search:
        like = f"%{search.strip()}%"
        clauses.append("(officer_id LIKE ? OR full_name LIKE ? OR email LIKE ?)")
        params.extend([like, like, like])
    if account_status:
        clauses.append("account_status = ?")
        params.append(account_status.value)
    if department:
        clauses.append("department LIKE ?")
        params.append(f"%{department.strip()}%")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM officers {where_sql} ORDER BY created_at DESC",
            tuple(params),
        ).fetchall()
    return [row_to_officer_profile(r) for r in rows]


@router.get("/officers/{user_id}/history")
def get_officer_search_history(
    user_id: str,
    request: Request,
    _admin: OfficerProfile = Depends(require_permission("investigations:read_all")),
) -> dict[str, Any]:
    """Return complete officer-wise investigation, OSINT search, and export history."""
    db = request.app.state.db
    with db.connection() as conn:
        off_row = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not off_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")

        cases = conn.execute(
            "SELECT * FROM investigations WHERE owner_user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE officer_user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        exports = conn.execute(
            "SELECT * FROM export_logs WHERE officer_user_id = ? ORDER BY exported_at DESC",
            (user_id,),
        ).fetchall()

    return {
        "officer": row_to_officer_profile(off_row).model_dump(),
        "cases": [dict(c) for c in cases],
        "osint_searches": [
            {
                **dict(r),
                "modules_requested": json.loads(r["modules_requested_json"]),
                "sources_consulted": json.loads(r["sources_consulted_json"]),
            }
            for r in runs
        ],
        "exports": [dict(e) for e in exports],
    }


@router.get("/investigations")
def monitor_all_investigations(
    request: Request,
    officer_id: Optional[str] = Query(default=None),
    case_id: Optional[str] = Query(default=None),
    identifier_type: Optional[str] = Query(default=None),
    _admin: OfficerProfile = Depends(require_permission("investigations:read_all")),
) -> list[dict[str, Any]]:
    """Complete investigation monitoring across all officers, cases, OSINT runs, and exports."""
    db = request.app.state.db
    clauses = []
    params: list[Any] = []
    if officer_id:
        clauses.append("i.owner_officer_id LIKE ?")
        params.append(f"%{officer_id.strip()}%")
    if case_id:
        clauses.append("i.case_id LIKE ?")
        params.append(f"%{case_id.strip()}%")
    if identifier_type:
        clauses.append("i.identifier_type = ?")
        params.append(identifier_type.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        rows = conn.execute(
            f"""
            SELECT
                i.*,
                o.full_name AS officer_name,
                o.department AS officer_department,
                (SELECT COUNT(*) FROM osint_runs r WHERE r.case_id = i.case_id) AS search_runs_count,
                (SELECT COUNT(*) FROM osint_findings f WHERE f.case_id = i.case_id) AS findings_count,
                (SELECT COUNT(*) FROM export_logs e WHERE e.case_id = i.case_id) AS exports_count,
                (SELECT MAX(r.created_at) FROM osint_runs r WHERE r.case_id = i.case_id) AS last_search_at
            FROM investigations i
            JOIN officers o ON o.id = i.owner_user_id
            {where_sql}
            ORDER BY i.updated_at DESC
            """,
            tuple(params),
        ).fetchall()
    return [dict(r) for r in rows]


@router.get("/cases/{case_id}/history")
def get_case_investigation_history(
    case_id: str,
    request: Request,
    _admin: OfficerProfile = Depends(require_permission("investigations:read_all")),
) -> dict[str, Any]:
    """Return full case-wise chronological history: searches, sources, findings, exports, and audit events."""
    db = request.app.state.db
    with db.connection() as conn:
        case_row = conn.execute(
            """
            SELECT i.*, o.full_name AS officer_name, o.department AS officer_department
            FROM investigations i
            JOIN officers o ON o.id = i.owner_user_id
            WHERE i.case_id = ?
            """,
            (case_id,),
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE case_id = ? ORDER BY created_at ASC",
            (case_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? ORDER BY collected_at ASC",
            (case_id,),
        ).fetchall()
        exports = conn.execute(
            "SELECT * FROM export_logs WHERE case_id = ? ORDER BY exported_at ASC",
            (case_id,),
        ).fetchall()
        audit_events = conn.execute(
            "SELECT * FROM audit_logs WHERE target_id = ? ORDER BY seq ASC",
            (case_id,),
        ).fetchall()

    return {
        "case": dict(case_row),
        "osint_runs": [
            {
                **dict(r),
                "modules_requested": json.loads(r["modules_requested_json"]),
                "sources_consulted": json.loads(r["sources_consulted_json"]),
            }
            for r in runs
        ],
        "findings": [{**dict(f), "data": json.loads(f["data_json"])} for f in findings],
        "exports": [dict(e) for e in exports],
        "audit_events": [
            {**dict(a), "details": json.loads(a["details_json"])}
            for a in audit_events
        ],
    }


@router.get("/security-alerts")
def get_security_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    _admin: OfficerProfile = Depends(require_permission("admin:security:read")),
) -> list[dict[str, Any]]:
    """Return security alerts and suspicious activity events (failed logins, unauthorized access, burst searches, role changes)."""
    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM audit_logs
            WHERE severity IN ('security_alert', 'warning')
            ORDER BY seq DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [{**dict(r), "details": json.loads(r["details_json"])} for r in rows]


@router.get("/exports")
def get_export_activity_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    _admin: OfficerProfile = Depends(require_permission("admin:exports:read")),
) -> list[dict[str, Any]]:
    """Return report download and export activity logs."""
    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT e.*, o.full_name AS officer_name, i.title AS case_title
            FROM export_logs e
            JOIN officers o ON o.id = e.officer_user_id
            JOIN investigations i ON i.case_id = e.case_id
            ORDER BY e.exported_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


@router.get("/activity")
def get_admin_activity_history(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    _admin: OfficerProfile = Depends(require_permission("admin:audit:read")),
) -> list[dict[str, Any]]:
    """Dedicated history of all administrative actions (approvals, rejections, role changes, suspensions, revocations)."""
    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM audit_logs
            WHERE action LIKE 'admin.%' OR action LIKE 'system.%'
            ORDER BY seq DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [{**dict(r), "details": json.loads(r["details_json"])} for r in rows]


@router.post("/officers/{user_id}/approve", response_model=OfficerProfile)
def approve_officer(
    user_id: str,
    payload: ApproveOfficerRequest,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:officers:approve")),
) -> OfficerProfile:
    """Approve a pending officer registration and atomically assign a permanent Officer ID."""
    if payload.role == Role.SUPER_ADMIN and admin.role != Role.SUPER_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can grant the super_admin role.",
        )
    if admin.role == Role.HQ_ADMIN and payload.role in (Role.SUPER_ADMIN, Role.ADMIN, Role.AUDITOR):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="HQ Admin cannot assign unrestricted admin or auditor roles; only Super Admin may grant them.",
        )
    if payload.custom_permissions is not None and admin.role != Role.SUPER_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can assign custom permissions.",
        )

    db = request.app.state.db
    now = utc_now_iso()
    perms = (
        payload.custom_permissions
        if payload.custom_permissions is not None
        else ROLE_DEFAULT_PERMISSIONS[payload.role]
    )

    with db.connection() as conn:
        target = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")
        if target["account_status"] == AccountStatus.APPROVED.value and target["officer_id"]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Officer is already approved with Officer ID {target['officer_id']}.",
            )

        assigned_cell_id = payload.cyber_cell_id.strip().upper() if payload.cyber_cell_id else None
        if assigned_cell_id:
            cell_row = conn.execute(
                "SELECT cell_id FROM cyber_cells WHERE cell_id = ?", (assigned_cell_id,)
            ).fetchone()
            if not cell_row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cyber Cell not found.")

        officer_id = target["officer_id"] or db.generate_next_officer_id(conn)
        conn.execute(
            """
            UPDATE officers
            SET officer_id = ?,
                role = ?,
                department = COALESCE(?, department),
                designation = COALESCE(?, designation),
                jurisdiction = COALESCE(?, jurisdiction),
                cyber_cell_id = COALESCE(?, cyber_cell_id),
                permissions_json = ?,
                account_status = ?,
                approval_status = ?,
                approved_by = ?,
                approved_at = ?,
                rejection_reason = NULL,
                updated_at = ?
            WHERE id = ?
            """,
            (
                officer_id,
                payload.role.value,
                payload.department.strip() if payload.department else None,
                payload.designation.strip() if payload.designation else None,
                payload.jurisdiction.strip() if payload.jurisdiction else None,
                assigned_cell_id,
                json.dumps(perms),
                AccountStatus.APPROVED.value,
                ApprovalStatus.APPROVED.value,
                admin.id,
                now,
                now,
                user_id,
            ),
        )
        record_audit_event(
            conn,
            action="admin.officer_approved",
            actor_user_id=admin.id,
            actor_officer_id=admin.officer_id,
            actor_role=admin.role.value,
            severity="info",
            target_type="officer",
            target_id=user_id,
            ip_address=get_client_ip(request),
            details={
                "assigned_officer_id": officer_id,
                "assigned_role": payload.role.value,
                "verification_note": payload.verification_note,
            },
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(updated)


@router.post("/officers/{user_id}/reject", response_model=OfficerProfile)
def reject_officer(
    user_id: str,
    payload: RejectOfficerRequest,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:officers:approve")),
) -> OfficerProfile:
    """Reject a pending registration and record the administrative justification."""
    db = request.app.state.db
    now = utc_now_iso()

    with db.connection() as conn:
        target = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")
        if target["account_status"] == AccountStatus.APPROVED.value:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot reject an already approved officer; use suspend instead.",
            )

        conn.execute(
            """
            UPDATE officers
            SET account_status = ?, approval_status = ?, rejection_reason = ?, permissions_json = '[]', updated_at = ?
            WHERE id = ?
            """,
            (
                AccountStatus.REJECTED.value,
                ApprovalStatus.REJECTED.value,
                payload.reason.strip(),
                now,
                user_id,
            ),
        )
        record_audit_event(
            conn,
            action="admin.officer_rejected",
            actor_user_id=admin.id,
            actor_officer_id=admin.officer_id,
            actor_role=admin.role.value,
            severity="warning",
            target_type="officer",
            target_id=user_id,
            ip_address=get_client_ip(request),
            details={"reason": payload.reason.strip()},
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(updated)


@router.patch("/officers/{user_id}/role", response_model=OfficerProfile)
def update_officer_role(
    user_id: str,
    payload: UpdateRoleRequest,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:officers:manage_roles")),
) -> OfficerProfile:
    """Update an approved officer's role, department, jurisdiction, or permissions."""
    if user_id == admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot modify their own role or privileges.",
        )
    if payload.role == Role.SUPER_ADMIN and admin.role != Role.SUPER_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can assign the super_admin role.",
        )
    if admin.role == Role.HQ_ADMIN and payload.role in (Role.SUPER_ADMIN, Role.ADMIN, Role.AUDITOR):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="HQ Admin cannot assign unrestricted admin or auditor roles; only Super Admin may grant them.",
        )
    if payload.permissions is not None and admin.role != Role.SUPER_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can assign custom permissions.",
        )

    db = request.app.state.db
    now = utc_now_iso()
    new_perms = (
        payload.permissions
        if payload.permissions is not None
        else ROLE_DEFAULT_PERMISSIONS[payload.role]
    )

    with db.connection() as conn:
        target = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")

        assigned_cell_id = payload.cyber_cell_id.strip().upper() if payload.cyber_cell_id else None
        if assigned_cell_id:
            cell_row = conn.execute(
                "SELECT cell_id FROM cyber_cells WHERE cell_id = ?", (assigned_cell_id,)
            ).fetchone()
            if not cell_row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cyber Cell not found.")

        old_role = target["role"]
        conn.execute(
            """
            UPDATE officers
            SET role = ?,
                department = COALESCE(?, department),
                jurisdiction = COALESCE(?, jurisdiction),
                cyber_cell_id = COALESCE(?, cyber_cell_id),
                permissions_json = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                payload.role.value,
                payload.department.strip() if payload.department else None,
                payload.jurisdiction.strip() if payload.jurisdiction else None,
                assigned_cell_id,
                json.dumps(new_perms),
                now,
                user_id,
            ),
        )
        record_audit_event(
            conn,
            action="admin.role_updated",
            actor_user_id=admin.id,
            actor_officer_id=admin.officer_id,
            actor_role=admin.role.value,
            severity="warning",
            target_type="officer",
            target_id=user_id,
            ip_address=get_client_ip(request),
            details={
                "target_officer_id": target["officer_id"],
                "old_role": old_role,
                "new_role": payload.role.value,
                "department": payload.department,
                "reason": payload.reason.strip(),
            },
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(updated)


@router.post("/officers/{user_id}/suspend", response_model=OfficerProfile)
def suspend_officer(
    user_id: str,
    payload: SuspendOfficerRequest,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:officers:suspend")),
) -> OfficerProfile:
    """Suspend an officer account and immediately revoke all active sessions."""
    if user_id == admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot suspend their own account.",
        )

    db = request.app.state.db
    now = utc_now_iso()

    with db.connection() as conn:
        target = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")

        conn.execute(
            "UPDATE officers SET account_status = ?, updated_at = ? WHERE id = ?",
            (AccountStatus.SUSPENDED.value, now, user_id),
        )
        revoked = conn.execute(
            """
            UPDATE sessions
            SET revoked_at = ?, revoked_by = ?, revoke_reason = ?
            WHERE user_id = ? AND revoked_at IS NULL
            """,
            (now, admin.id, f"account_suspended: {payload.reason.strip()}", user_id),
        ).rowcount

        record_audit_event(
            conn,
            action="admin.officer_suspended",
            actor_user_id=admin.id,
            actor_officer_id=admin.officer_id,
            actor_role=admin.role.value,
            severity="security_alert",
            target_type="officer",
            target_id=user_id,
            ip_address=get_client_ip(request),
            details={
                "target_officer_id": target["officer_id"],
                "reason": payload.reason.strip(),
                "sessions_revoked": revoked,
            },
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(updated)


@router.post("/officers/{user_id}/reactivate", response_model=OfficerProfile)
def reactivate_officer(
    user_id: str,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:officers:suspend")),
) -> OfficerProfile:
    """Reactivate a previously suspended officer account."""
    db = request.app.state.db
    now = utc_now_iso()

    with db.connection() as conn:
        target = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")
        if not target["officer_id"]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Account was never approved; use the approve endpoint instead.",
            )

        conn.execute(
            "UPDATE officers SET account_status = ?, updated_at = ? WHERE id = ?",
            (AccountStatus.APPROVED.value, now, user_id),
        )
        record_audit_event(
            conn,
            action="admin.officer_reactivated",
            actor_user_id=admin.id,
            actor_officer_id=admin.officer_id,
            actor_role=admin.role.value,
            severity="info",
            target_type="officer",
            target_id=user_id,
            ip_address=get_client_ip(request),
            details={"target_officer_id": target["officer_id"]},
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(updated)


@router.post("/officers/{user_id}/revoke-sessions")
def revoke_officer_sessions(
    user_id: str,
    request: Request,
    admin: OfficerProfile = Depends(require_permission("admin:sessions:revoke")),
) -> dict[str, Any]:
    """Revoke all active JWT sessions for a given officer immediately."""
    db = request.app.state.db
    now = utc_now_iso()

    with db.connection() as conn:
        target = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")

        count = conn.execute(
            """
            UPDATE sessions
            SET revoked_at = ?, revoked_by = ?, revoke_reason = 'admin_revoked'
            WHERE user_id = ? AND revoked_at IS NULL
            """,
            (now, admin.id, user_id),
        ).rowcount

        record_audit_event(
            conn,
            action="admin.sessions_revoked",
            actor_user_id=admin.id,
            actor_officer_id=admin.officer_id,
            actor_role=admin.role.value,
            severity="warning",
            target_type="officer",
            target_id=user_id,
            ip_address=get_client_ip(request),
            details={"target_officer_id": target["officer_id"], "revoked_count": count},
        )
    return {"user_id": user_id, "revoked_sessions": count}


@router.get("/audit-logs")
def get_audit_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    severity: Optional[str] = Query(default=None),
    action: Optional[str] = Query(default=None),
    _admin: OfficerProfile = Depends(require_permission("admin:audit:read")),
) -> list[dict[str, Any]]:
    """Read-only view of tamper-evident audit logs."""
    db = request.app.state.db
    clauses = []
    params: list[Any] = []
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if action:
        clauses.append("action LIKE ?")
        params.append(f"%{action}%")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db.connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM audit_logs {where_sql} ORDER BY seq DESC LIMIT ?",
            tuple(params),
        ).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        if "timestamp" in item:
            item["timestamp"] = normalize_audit_timestamp(item["timestamp"])
        item["details"] = json.loads(item.pop("details_json", "{}"))
        result.append(item)
    return result


@router.get("/audit-logs/verify", response_model=AuditVerifyResponse)
def verify_audit_logs(
    request: Request,
    _admin: OfficerProfile = Depends(require_permission("admin:audit:verify")),
) -> AuditVerifyResponse:
    """Recompute and verify the entire SHA-256 audit log hash chain."""
    result = verify_audit_chain(request.app.state.db)
    return AuditVerifyResponse(**result)
