"""Phase 1 access-controlled Investigation Case scaffold.

Enforces:
- Only Admin-approved officers with `investigations:create` can open a case.
- Mandatory case reference & lawful investigation purpose.
- Case-level access control: officers see only their own/shared cases; Admins & Auditors have oversight.
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import record_audit_event
from app.database import utc_now_iso
from app.models import (
    CreateInvestigationRequest,
    InvestigationRecord,
    OfficerProfile,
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
        created_at=row["created_at"],
    )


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
    """List investigations permitted by the officer's role and case-level access control."""
    db = request.app.state.db
    with db.connection() as conn:
        if "investigations:read_all" in officer.permissions:
            rows = conn.execute(
                "SELECT * FROM investigations ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM investigations WHERE owner_user_id = ? ORDER BY created_at DESC",
                (officer.id,),
            ).fetchall()
    return [_row_to_case(r) for r in rows]


@router.get("/{case_id}", response_model=InvestigationRecord)
def get_investigation(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> InvestigationRecord:
    """Retrieve a single investigation with strict case-level access enforcement."""
    db = request.app.state.db
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

        shared_with = json.loads(row["shared_with_json"] or "[]")
        can_access = (
            row["owner_user_id"] == officer.id
            or officer.id in shared_with
            or "investigations:read_all" in officer.permissions
        )
        if not can_access:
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
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you are not assigned to this investigation.",
            )
        return _row_to_case(row)
