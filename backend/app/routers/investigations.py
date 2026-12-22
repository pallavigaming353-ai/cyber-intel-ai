"""Access-controlled Investigation Case APIs.

Enforces (SEC-09):
- Only Admin-approved officers with `investigations:create` can open a case.
- Consistent case isolation across list AND detail endpoints:
    * owner_user_id == officer.id
    * officer.id in shared_with_json
    * same department when holding `investigations:read_department`
    * global oversight when holding `investigations:read_all`
- Case updates and sharing restricted to owner or super_admin (auditors stay read-only).
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import normalize_audit_timestamp, record_audit_event
from app.database import utc_now_iso
from app.models import (
    AccountStatus,
    CreateInvestigationRequest,
    InvestigationRecord,
    OfficerProfile,
    Role,
    ShareInvestigationRequest,
    UpdateInvestigationRequest,
)
from app.rbac import get_client_ip, require_approved_officer, require_permission

router = APIRouter(prefix="/investigations", tags=["Investigations"])


def _row_to_case(row) -> InvestigationRecord:
    return InvestigationRecord(
        id=row["id"],
        case_id=row["case_id"],
        case_reference=row["case_reference"],
        title=row["title"],
        lawful_purpose=row["lawful_purpose"],
        identifier_type=row["identifier_type"],
        identifier_value=row["identifier_value"],
        status=row["status"],
        owner_user_id=row["owner_user_id"],
        owner_officer_id=row["owner_officer_id"],
        shared_with=json.loads(row["shared_with_json"] or "[]"),
        created_at=normalize_audit_timestamp(row["created_at"]),
    )


def _can_access_case(row, officer: OfficerProfile, owner_department: str | None) -> bool:
    if "investigations:read_all" in officer.permissions:
        return True
    shared_with = json.loads(row["shared_with_json"] or "[]")
    if row["owner_user_id"] == officer.id or officer.id in shared_with:
        return True
    if (
        "investigations:read_department" in officer.permissions
        and owner_department
        and officer.department
        and owner_department.strip().lower() == officer.department.strip().lower()
    ):
        return True
    return False


@router.post("", response_model=InvestigationRecord, status_code=status.HTTP_201_CREATED)
def create_investigation(
    payload: CreateInvestigationRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("investigations:create")),
) -> InvestigationRecord:
    """Open a new lawful investigation case tied to the officer's permanent Officer ID."""
    db = request.app.state.db
    now = utc_now_iso()
    record_id = str(uuid.uuid4())

    with db.connection() as conn:
        case_id = db.generate_next_case_id(conn)
        conn.execute(
            """
            INSERT INTO investigations (
                id, case_id, case_reference, title, lawful_purpose,
                identifier_type, identifier_value, status,
                owner_user_id, owner_officer_id, shared_with_json,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, '[]', ?, ?)
            """,
            (
                record_id,
                case_id,
                payload.case_reference.strip(),
                payload.title.strip(),
                payload.lawful_purpose.strip(),
                payload.identifier_type.value,
                payload.identifier_value.strip(),
                officer.id,
                officer.officer_id,
                now,
                now,
            ),
        )
        record_audit_event(
            conn,
            action="investigation.created",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="investigation",
            target_id=case_id,
            ip_address=get_client_ip(request),
            details={
                "case_reference": payload.case_reference.strip(),
                "identifier_type": payload.identifier_type.value,
            },
        )
        row = conn.execute("SELECT * FROM investigations WHERE id = ?", (record_id,)).fetchone()
        return _row_to_case(row)


@router.get("", response_model=list[InvestigationRecord])
def list_investigations(
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> list[InvestigationRecord]:
    """List investigations permitted by role, ownership, department, and explicit sharing."""
    has_any_read = any(
        p in officer.permissions
        for p in ("investigations:read_all", "investigations:read_department", "investigations:read_own")
    )
    if not has_any_read:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to list investigations.",
        )

    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT i.*, o.department AS owner_department
            FROM investigations i
            JOIN officers o ON o.id = i.owner_user_id
            ORDER BY i.created_at DESC
            """
        ).fetchall()

    visible = [r for r in rows if _can_access_case(r, officer, r["owner_department"])]
    return [_row_to_case(r) for r in visible]


@router.get("/{case_id}", response_model=InvestigationRecord)
def get_investigation(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> InvestigationRecord:
    """Retrieve a single investigation with consistent case-level access enforcement."""
    db = request.app.state.db
    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT i.*, o.department AS owner_department
            FROM investigations i
            JOIN officers o ON o.id = i.owner_user_id
            WHERE i.case_id = ?
            """,
            (case_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

        if not _can_access_case(row, officer, row["owner_department"]):
            record_audit_event(
                conn,
                action="investigation.unauthorized_case_access",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="investigation",
                target_id=case_id,
                ip_address=get_client_ip(request),
                details={"owner_officer_id": row["owner_officer_id"]},
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you are not assigned to this investigation.",
            )
        return _row_to_case(row)


@router.patch("/{case_id}", response_model=InvestigationRecord)
def update_investigation(
    case_id: str,
    payload: UpdateInvestigationRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("investigations:create")),
) -> InvestigationRecord:
    """Update title, purpose, or status of a case (owner or super_admin only)."""
    db = request.app.state.db
    now = utc_now_iso()
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        if row["owner_user_id"] != officer.id and officer.role != Role.SUPER_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the case owner or a Super Admin can modify this case.",
            )

        conn.execute(
            """
            UPDATE investigations
            SET title = COALESCE(?, title),
                lawful_purpose = COALESCE(?, lawful_purpose),
                status = COALESCE(?, status),
                updated_at = ?
            WHERE case_id = ?
            """,
            (
                payload.title.strip() if payload.title is not None else None,
                payload.lawful_purpose.strip() if payload.lawful_purpose is not None else None,
                payload.status.value if payload.status is not None else None,
                now,
                case_id,
            ),
        )
        record_audit_event(
            conn,
            action="investigation.updated",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="investigation",
            target_id=case_id,
            ip_address=get_client_ip(request),
            details={"new_status": payload.status.value if payload.status else None},
        )
        updated = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        return _row_to_case(updated)


@router.post("/{case_id}/share", response_model=InvestigationRecord)
def share_investigation(
    case_id: str,
    payload: ShareInvestigationRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("investigations:create")),
) -> InvestigationRecord:
    """Explicitly share a case with approved officers (owner or super_admin only)."""
    db = request.app.state.db
    now = utc_now_iso()
    requested_ids = sorted({uid.strip() for uid in payload.officer_user_ids if uid.strip()})

    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        if row["owner_user_id"] != officer.id and officer.role != Role.SUPER_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the case owner or a Super Admin can share this case.",
            )

        valid_ids: list[str] = []
        for uid in requested_ids:
            if uid == row["owner_user_id"]:
                continue
            target = conn.execute(
                "SELECT id, account_status FROM officers WHERE id = ?", (uid,)
            ).fetchone()
            if not target or target["account_status"] != AccountStatus.APPROVED.value:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Target officer '{uid}' does not exist or is not approved.",
                )
            valid_ids.append(uid)

        conn.execute(
            "UPDATE investigations SET shared_with_json = ?, updated_at = ? WHERE case_id = ?",
            (json.dumps(valid_ids), now, case_id),
        )
        record_audit_event(
            conn,
            action="investigation.shared",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="investigation",
            target_id=case_id,
            ip_address=get_client_ip(request),
            details={"shared_with_count": len(valid_ids)},
        )
        updated = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        return _row_to_case(updated)
