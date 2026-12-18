"""Investigation Case Workspace, Findings Retrieval, and Logged Evidence Export."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import normalize_audit_timestamp, record_audit_event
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
        created_at=normalize_audit_timestamp(row["created_at"]),
    )


def _assert_case_access(conn, case_row, officer: OfficerProfile, request: Request) -> None:
    shared_with = json.loads(case_row["shared_with_json"] or "[]")
    can_access = (
        case_row["owner_user_id"] == officer.id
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
            target_id=case_row["case_id"],
            ip_address=get_client_ip(request),
            details={"owner_officer_id": case_row["owner_officer_id"]},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you are not assigned to this investigation.",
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
                "lawful_purpose": payload.lawful_purpose.strip(),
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
        _assert_case_access(conn, row, officer, request)
        return _row_to_case(row)


@router.get("/{case_id}/findings")
def get_case_findings(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Return all OSINT runs and source-backed findings for an authorised case."""
    db = request.app.state.db
    with db.connection() as conn:
        case_row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        _assert_case_access(conn, case_row, officer, request)

        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE case_id = ? ORDER BY created_at DESC",
            (case_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? ORDER BY collected_at DESC",
            (case_id,),
        ).fetchall()

    return {
        "case": _row_to_case(case_row).model_dump(),
        "runs": [
            {
                **dict(r),
                "modules_requested": json.loads(r["modules_requested_json"]),
                "sources_consulted": json.loads(r["sources_consulted_json"]),
            }
            for r in runs
        ],
        "findings": [
            {**dict(f), "data": json.loads(f["data_json"])}
            for f in findings
        ],
    }


@router.post("/{case_id}/export")
def export_case_report(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("reports:export")),
) -> dict[str, Any]:
    """Generate a SHA-256-hashed JSON case intelligence export and log the download."""
    db = request.app.state.db
    now = utc_now_iso()
    export_id = f"EXP-{uuid.uuid4().hex[:12].upper()}"
    ip = get_client_ip(request)

    with db.connection() as conn:
        case_row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        _assert_case_access(conn, case_row, officer, request)

        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE case_id = ? ORDER BY created_at ASC",
            (case_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? ORDER BY collected_at ASC",
            (case_id,),
        ).fetchall()

        bundle = {
            "export_id": export_id,
            "generated_at": now,
            "exported_by_officer_id": officer.officer_id,
            "case": _row_to_case(case_row).model_dump(),
            "runs": [
                {
                    "run_id": r["run_id"],
                    "officer_id": r["officer_id"],
                    "identifier_value": r["identifier_value"],
                    "lawful_purpose": r["lawful_purpose"],
                    "modules_requested": json.loads(r["modules_requested_json"]),
                    "sources_consulted": json.loads(r["sources_consulted_json"]),
                    "status": r["status"],
                    "created_at": r["created_at"],
                }
                for r in runs
            ],
            "findings": [
                {
                    "finding_id": f["finding_id"],
                    "module": f["module"],
                    "category": f["category"],
                    "source_name": f["source_name"],
                    "source_url": f["source_url"],
                    "collected_at": f["collected_at"],
                    "data_status": f["data_status"],
                    "confidence": f["confidence"],
                    "verification_status": f["verification_status"],
                    "summary": f["summary"],
                    "data": json.loads(f["data_json"]),
                }
                for f in findings
            ],
            "limitations_notice": (
                "OSINT findings reflect publicly accessible sources at collection time and are "
                "unverified unless explicitly marked verified by the investigating officer."
            ),
        }
        canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sha256_hash = hashlib.sha256(canonical).hexdigest()

        conn.execute(
            """
            INSERT INTO export_logs (
                export_id, case_id, officer_user_id, officer_id,
                export_format, sha256_hash, ip_address, exported_at
            ) VALUES (?, ?, ?, ?, 'json', ?, ?, ?)
            """,
            (export_id, case_id, officer.id, officer.officer_id, sha256_hash, ip, now),
        )
        record_audit_event(
            conn,
            action="report.exported",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="warning",
            target_type="investigation",
            target_id=case_id,
            ip_address=ip,
            details={
                "export_id": export_id,
                "export_format": "json",
                "sha256_hash": sha256_hash,
            },
        )

    return {
        "export_id": export_id,
        "sha256_hash": sha256_hash,
        "bundle": bundle,
    }
