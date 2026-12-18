"""Admin Control Panel APIs: overview, officer approval & ID issuance, RBAC, session revocation, and tamper-evident audit logs."""

from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.audit import record_audit_event, verify_audit_chain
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
    """Return real-time operational and security metrics for the Admin Dashboard."""
    db = request.app.state.db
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
            LIMIT 10
            """
        ).fetchall()

    return {
        "total_officers": int(counts["total_officers"] or 0),
        "approved_officers": int(counts["approved_officers"] or 0),
        "pending_approvals": int(counts["pending_approvals"] or 0),
        "suspended_accounts": int(counts["suspended_accounts"] or 0),
        "rejected_accounts": int(counts["rejected_accounts"] or 0),
        "total_investigations": int(inv_count),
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

        officer_id = target["officer_id"] or db.generate_next_officer_id(conn)
        conn.execute(
            """
            UPDATE officers
            SET officer_id = ?,
                role = ?,
                department = COALESCE(?, department),
                designation = COALESCE(?, designation),
                jurisdiction = COALESCE(?, jurisdiction),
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

        old_role = target["role"]
        conn.execute(
            """
            UPDATE officers
            SET role = ?,
                department = COALESCE(?, department),
                jurisdiction = COALESCE(?, jurisdiction),
                permissions_json = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                payload.role.value,
                payload.department.strip() if payload.department else None,
                payload.jurisdiction.strip() if payload.jurisdiction else None,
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
