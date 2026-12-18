"""HQ Administration, Multi-Cell RBAC, and Controlled HQ Inspection Access APIs.

Enforces strict organisational separation:
  - HQ Admin (`hq_admin`): manages HQ operations, Cyber Cell directory, user assignments,
    and submits scoped, time-bounded inspection requests. Does NOT have unrestricted
    access to any Cyber Cell's operational OSINT search data.
  - Cyber Cell Admin (`cell_admin`): manages only their own cell's officers, inspects
    only their own cell's OSINT search history, and approves/rejects/revokes incoming
    HQ inspection requests for their own cell.
  - Zero cross-cell IDOR: Officer ID, Role, and Cyber Cell ID are strictly derived
    from verified server-side authentication state.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.audit import normalize_audit_timestamp, record_audit_event
from app.database import utc_now_iso
from app.models import (
    AssignOfficerCellRequest,
    CreateCyberCellRequest,
    CreateInspectionRequest,
    InspectionDecisionRequest,
    OfficerProfile,
    ROLE_DEFAULT_PERMISSIONS,
    RevokeInspectionRequest,
    Role,
)
from app.rbac import get_client_ip, require_approved_officer, require_permission, row_to_officer_profile

router = APIRouter(tags=["HQ & Cyber Cell Governance"])


def _parse_utc(ts: Any) -> Optional[datetime]:
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _format_cell_row(row: Any, officer_count: int = 0) -> dict[str, Any]:
    return {
        "cell_id": row["cell_id"],
        "cell_name": row["cell_name"],
        "jurisdiction": row["jurisdiction"],
        "incharge_user_id": row["incharge_user_id"],
        "status": row["status"],
        "officer_count": officer_count,
        "created_at": normalize_audit_timestamp(row["created_at"]),
        "updated_at": normalize_audit_timestamp(row["updated_at"]),
    }


def _format_inspection_row(row: Any) -> dict[str, Any]:
    return {
        "request_id": row["request_id"],
        "hq_requester_user_id": row["hq_requester_user_id"],
        "hq_requester_officer_id": row["hq_requester_officer_id"],
        "target_cell_id": row["target_cell_id"],
        "purpose_category": row["purpose_category"],
        "reason": row["reason"],
        "scope_type": row["scope_type"],
        "scope": json.loads(row["scope_json"] or "{}"),
        "requested_duration_hours": int(row["requested_duration_hours"]),
        "status": row["status"],
        "decided_by_user_id": row["decided_by_user_id"],
        "decided_by_officer_id": row["decided_by_officer_id"],
        "decision_note": row["decision_note"],
        "decided_at": normalize_audit_timestamp(row["decided_at"]) if row["decided_at"] else None,
        "access_starts_at": normalize_audit_timestamp(row["access_starts_at"]) if row["access_starts_at"] else None,
        "access_expires_at": normalize_audit_timestamp(row["access_expires_at"]) if row["access_expires_at"] else None,
        "revoked_by_user_id": row["revoked_by_user_id"],
        "revoked_at": normalize_audit_timestamp(row["revoked_at"]) if row["revoked_at"] else None,
        "revoke_reason": row["revoke_reason"],
        "created_at": normalize_audit_timestamp(row["created_at"]),
        "updated_at": normalize_audit_timestamp(row["updated_at"]),
    }


def _format_search_row(row: Any, *, include_findings: bool = False) -> dict[str, Any]:
    item: dict[str, Any] = {
        "search_id": row["search_id"],
        "officer_id": row["officer_id"],
        "cyber_cell_id": row["cyber_cell_id"],
        "case_id": row["case_id"],
        "module": row["module"],
        "masked_target": row["masked_target"],
        "status": row["status"],
        "sources_consulted": json.loads(row["sources_json"] or "[]"),
        "evidence_references": json.loads(row["evidence_refs_json"] or "[]"),
        "findings_count": int(row["findings_count"] or 0),
        "created_at": normalize_audit_timestamp(row["created_at"]),
    }
    if include_findings:
        item["findings"] = json.loads(row["findings_json"] or "[]")
    return item


def _sync_expiry_if_needed(conn: Any, req_row: Any, ip: str) -> Any:
    """Automatically transition an approved request to `expired` once access_expires_at passes."""
    if req_row["status"] != "approved":
        return req_row
    exp_dt = _parse_utc(req_row["access_expires_at"])
    if exp_dt is not None and datetime.now(timezone.utc) >= exp_dt:
        now = utc_now_iso()
        conn.execute(
            "UPDATE hq_inspection_requests SET status = 'expired', updated_at = ? WHERE request_id = ?",
            (now, req_row["request_id"]),
        )
        record_audit_event(
            conn,
            action="hq_inspection.expired",
            actor_user_id=None,
            actor_officer_id="SYSTEM",
            actor_role="system",
            severity="info",
            target_type="hq_inspection_request",
            target_id=req_row["request_id"],
            ip_address=ip,
            details={
                "target_cell_id": req_row["target_cell_id"],
                "access_expires_at": normalize_audit_timestamp(req_row["access_expires_at"]),
            },
        )
        return conn.execute(
            "SELECT * FROM hq_inspection_requests WHERE request_id = ?",
            (req_row["request_id"],),
        ).fetchone()
    return req_row


def _fetch_scoped_cell_searches(conn: Any, req_row: Any) -> list[dict[str, Any]]:
    """Fetch ONLY the osint_searches matching target_cell_id and the approved scope."""
    cell_id = req_row["target_cell_id"]
    scope_type = req_row["scope_type"]
    scope = json.loads(req_row["scope_json"] or "{}")

    rows = conn.execute(
        "SELECT * FROM osint_searches WHERE cyber_cell_id = ? ORDER BY created_at DESC",
        (cell_id,),
    ).fetchall()

    allowed_search_ids = set(scope.get("search_ids") or [])
    allowed_officer_ids = set(scope.get("officer_ids") or [])
    date_from_dt = _parse_utc(scope.get("date_from")) if scope.get("date_from") else None
    date_to_dt = _parse_utc(scope.get("date_to")) if scope.get("date_to") else None

    # Defense-in-depth: never fall back to returning all cell records on empty scope filters
    if scope_type == "search_ids" and not allowed_search_ids:
        return []
    if scope_type == "officer_history" and not allowed_officer_ids:
        return []
    if scope_type == "findings" and not allowed_search_ids and not allowed_officer_ids:
        return []
    if scope_type == "date_range" and date_from_dt is None and date_to_dt is None:
        return []

    matched: list[dict[str, Any]] = []
    for r in rows:
        if scope_type == "search_ids" and r["search_id"] not in allowed_search_ids:
            continue
        if scope_type == "officer_history" and r["officer_id"] not in allowed_officer_ids:
            continue
        if scope_type == "date_range":
            created_dt = _parse_utc(r["created_at"])
            if date_from_dt and created_dt and created_dt < date_from_dt:
                continue
            if date_to_dt and created_dt and created_dt > date_to_dt:
                continue
        if scope_type == "findings":
            if allowed_search_ids and r["search_id"] not in allowed_search_ids:
                continue
            if allowed_officer_ids and r["officer_id"] not in allowed_officer_ids:
                continue

        matched.append(_format_search_row(r, include_findings=(scope_type == "findings")))
    return matched


def _require_cell_membership(officer: OfficerProfile) -> str:
    if not officer.cyber_cell_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: officer is not assigned to any Cyber Cell.",
        )
    return officer.cyber_cell_id


# ===========================================================================
# HQ ADMINISTRATION ENDPOINTS (/api/v1/hq/...)
# ===========================================================================

@router.post("/hq/cells", status_code=status.HTTP_201_CREATED)
def create_cyber_cell(
    payload: CreateCyberCellRequest,
    request: Request,
    hq_admin: OfficerProfile = Depends(require_permission("hq:manage_cells")),
) -> dict[str, Any]:
    """Create a new Cyber Cell in the organisational directory (HQ Admin function)."""
    db = request.app.state.db
    now = utc_now_iso()
    cell_id = payload.cell_id.strip().upper()
    ip = get_client_ip(request)

    with db.connection() as conn:
        existing = conn.execute(
            "SELECT cell_id FROM cyber_cells WHERE cell_id = ? OR LOWER(cell_name) = LOWER(?)",
            (cell_id, payload.cell_name.strip()),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A Cyber Cell with this ID or name already exists.",
            )

        if payload.incharge_user_id:
            inc = conn.execute(
                "SELECT id FROM officers WHERE id = ? AND account_status = 'approved'",
                (payload.incharge_user_id,),
            ).fetchone()
            if not inc:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Designated Cell Incharge must be an existing approved officer.",
                )

        conn.execute(
            """
            INSERT INTO cyber_cells (
                cell_id, cell_name, jurisdiction, incharge_user_id, status,
                created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?)
            """,
            (
                cell_id,
                payload.cell_name.strip(),
                payload.jurisdiction.strip(),
                payload.incharge_user_id,
                hq_admin.id,
                now,
                now,
            ),
        )

        if payload.incharge_user_id:
            conn.execute(
                """
                UPDATE officers
                SET cyber_cell_id = ?, role = ?, permissions_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    cell_id,
                    Role.CELL_ADMIN.value,
                    json.dumps(ROLE_DEFAULT_PERMISSIONS[Role.CELL_ADMIN]),
                    now,
                    payload.incharge_user_id,
                ),
            )

        record_audit_event(
            conn,
            action="hq.cell_created",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="info",
            target_type="cyber_cell",
            target_id=cell_id,
            ip_address=ip,
            details={
                "cell_name": payload.cell_name.strip(),
                "jurisdiction": payload.jurisdiction.strip(),
                "incharge_user_id": payload.incharge_user_id,
            },
        )
        row = conn.execute("SELECT * FROM cyber_cells WHERE cell_id = ?", (cell_id,)).fetchone()
        cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM officers WHERE cyber_cell_id = ?", (cell_id,)
        ).fetchone()["c"]
        return _format_cell_row(row, officer_count=int(cnt))


@router.get("/hq/cells")
def list_cyber_cells(
    request: Request,
    _hq_admin: OfficerProfile = Depends(require_permission("hq:manage_cells")),
) -> list[dict[str, Any]]:
    """Return the Cyber Cell directory (organisational metadata only; zero operational search data)."""
    db = request.app.state.db
    with db.connection() as conn:
        cells = conn.execute("SELECT * FROM cyber_cells ORDER BY cell_name ASC").fetchall()
        out = []
        for c in cells:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM officers WHERE cyber_cell_id = ?", (c["cell_id"],)
            ).fetchone()["c"]
            out.append(_format_cell_row(c, officer_count=int(cnt)))
    return out


@router.post("/hq/officers/{user_id}/assign-cell", response_model=OfficerProfile)
def assign_officer_to_cell(
    user_id: str,
    payload: AssignOfficerCellRequest,
    request: Request,
    hq_admin: OfficerProfile = Depends(require_permission("hq:manage_users")),
) -> OfficerProfile:
    """Assign an officer to a Cyber Cell and optionally designate them as Cell Admin (Incharge)."""
    db = request.app.state.db
    now = utc_now_iso()
    cell_id = payload.cyber_cell_id.strip().upper()
    ip = get_client_ip(request)

    with db.connection() as conn:
        cell = conn.execute("SELECT * FROM cyber_cells WHERE cell_id = ?", (cell_id,)).fetchone()
        if not cell:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cyber Cell not found.")
        off = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        if not off:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Officer not found.")

        if payload.make_cell_admin:
            conn.execute(
                """
                UPDATE officers
                SET cyber_cell_id = ?, role = ?, permissions_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    cell_id,
                    Role.CELL_ADMIN.value,
                    json.dumps(ROLE_DEFAULT_PERMISSIONS[Role.CELL_ADMIN]),
                    now,
                    user_id,
                ),
            )
            conn.execute(
                "UPDATE cyber_cells SET incharge_user_id = ?, updated_at = ? WHERE cell_id = ?",
                (user_id, now, cell_id),
            )
        else:
            conn.execute(
                "UPDATE officers SET cyber_cell_id = ?, updated_at = ? WHERE id = ?",
                (cell_id, now, user_id),
            )

        record_audit_event(
            conn,
            action="hq.officer_cell_assigned",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="info",
            target_type="officer",
            target_id=user_id,
            ip_address=ip,
            details={
                "cyber_cell_id": cell_id,
                "make_cell_admin": payload.make_cell_admin,
                "reason": payload.reason,
            },
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(updated)


@router.post("/hq/inspection-requests", status_code=status.HTTP_201_CREATED)
def create_hq_inspection_request(
    payload: CreateInspectionRequest,
    request: Request,
    hq_admin: OfficerProfile = Depends(require_permission("hq:inspection:request")),
) -> dict[str, Any]:
    """Submit a formal HQ Inspection & Data-Access Request to a Cyber Cell Admin."""
    db = request.app.state.db
    now = utc_now_iso()
    cell_id = payload.target_cell_id.strip().upper()
    req_id = f"INSP-{datetime.now(timezone.utc).year}-{uuid.uuid4().hex[:8].upper()}"
    ip = get_client_ip(request)

    clean_officer_ids = [o.strip() for o in payload.officer_ids if o.strip()]
    clean_search_ids = [s.strip() for s in payload.search_ids if s.strip()]
    clean_date_from: Optional[str] = None
    clean_date_to: Optional[str] = None

    if payload.scope_type.value == "search_ids" and not clean_search_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="scope_type='search_ids' requires at least one Search ID.",
        )
    if payload.scope_type.value == "officer_history" and not clean_officer_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="scope_type='officer_history' requires at least one Officer ID.",
        )
    if payload.scope_type.value == "findings" and not (clean_search_ids or clean_officer_ids):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="scope_type='findings' requires at least one Search ID or Officer ID.",
        )
    if payload.scope_type.value == "date_range":
        if not (payload.date_from or payload.date_to):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="scope_type='date_range' requires date_from and/or date_to.",
            )
        try:
            df_dt = _parse_utc(payload.date_from) if payload.date_from else None
            dt_dt = _parse_utc(payload.date_to) if payload.date_to else None
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid ISO-8601 timestamp in date_from/date_to.",
            ) from exc
        if df_dt and dt_dt and df_dt > dt_dt:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="date_from must be earlier than or equal to date_to.",
            )
        clean_date_from = df_dt.isoformat() if df_dt else None
        clean_date_to = dt_dt.isoformat() if dt_dt else None

    scope_obj = {
        "officer_ids": clean_officer_ids if payload.scope_type.value in ("officer_history", "findings") else [],
        "search_ids": clean_search_ids if payload.scope_type.value in ("search_ids", "findings") else [],
        "date_from": clean_date_from,
        "date_to": clean_date_to,
    }

    with db.connection() as conn:
        cell = conn.execute("SELECT * FROM cyber_cells WHERE cell_id = ?", (cell_id,)).fetchone()
        if not cell:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target Cyber Cell not found.")

        conn.execute(
            """
            INSERT INTO hq_inspection_requests (
                request_id, hq_requester_user_id, hq_requester_officer_id,
                target_cell_id, purpose_category, reason, scope_type, scope_json,
                requested_duration_hours, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                req_id,
                hq_admin.id,
                hq_admin.officer_id or "",
                cell_id,
                payload.purpose_category.value,
                payload.reason.strip(),
                payload.scope_type.value,
                json.dumps(scope_obj, sort_keys=True),
                payload.requested_duration_hours,
                now,
                now,
            ),
        )
        record_audit_event(
            conn,
            action="hq_inspection.requested",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="warning",
            target_type="cyber_cell",
            target_id=cell_id,
            ip_address=ip,
            details={
                "request_id": req_id,
                "purpose_category": payload.purpose_category.value,
                "reason": payload.reason.strip(),
                "scope_type": payload.scope_type.value,
                "scope": scope_obj,
                "requested_duration_hours": payload.requested_duration_hours,
            },
        )
        row = conn.execute(
            "SELECT * FROM hq_inspection_requests WHERE request_id = ?", (req_id,)
        ).fetchone()
        return _format_inspection_row(row)


@router.get("/hq/inspection-requests")
def list_hq_inspection_requests(
    request: Request,
    status_filter: Optional[str] = Query(default=None),
    _hq_admin: OfficerProfile = Depends(require_permission("hq:inspection:view_approved")),
) -> list[dict[str, Any]]:
    """List HQ inspection requests and their live status (with automatic expiry evaluation)."""
    db = request.app.state.db
    ip = get_client_ip(request)
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT * FROM hq_inspection_requests ORDER BY created_at DESC"
        ).fetchall()
        out = []
        for r in rows:
            synced = _sync_expiry_if_needed(conn, r, ip)
            if status_filter and synced["status"] != status_filter:
                continue
            out.append(_format_inspection_row(synced))
    return out


def _assert_active_hq_grant(conn: Any, request_id: str, hq_admin: OfficerProfile, ip: str) -> Any:
    row = conn.execute(
        "SELECT * FROM hq_inspection_requests WHERE request_id = ?", (request_id,)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inspection request not found.")
    if row["hq_requester_user_id"] != hq_admin.id and hq_admin.role != Role.SUPER_ADMIN:
        record_audit_event(
            conn,
            action="hq_inspection.unauthorized_access_blocked",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="security_alert",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={
                "reason": "requester_mismatch",
                "grant_requester_user_id": row["hq_requester_user_id"],
                "target_cell_id": row["target_cell_id"],
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inspection access denied: only the requesting HQ Admin may access this approved grant.",
        )
    row = _sync_expiry_if_needed(conn, row, ip)
    if row["status"] != "approved":
        record_audit_event(
            conn,
            action="hq_inspection.unauthorized_access_blocked",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="security_alert",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={"status": row["status"], "target_cell_id": row["target_cell_id"]},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Inspection access denied: request status is '{row['status']}'.",
        )
    return row


@router.get("/hq/inspection-requests/{request_id}/records")
def view_approved_inspection_records(
    request_id: str,
    request: Request,
    hq_admin: OfficerProfile = Depends(require_permission("hq:inspection:view_approved")),
) -> dict[str, Any]:
    """View ONLY the Cyber Cell operational records explicitly approved in an active HQ inspection grant."""
    db = request.app.state.db
    ip = get_client_ip(request)
    now = utc_now_iso()

    with db.connection() as conn:
        req_row = _assert_active_hq_grant(conn, request_id, hq_admin, ip)
        records = _fetch_scoped_cell_searches(conn, req_row)
        search_ids = [rec["search_id"] for rec in records]
        access_log_id = f"IAL-{uuid.uuid4().hex[:12].upper()}"

        conn.execute(
            """
            INSERT INTO hq_inspection_access_logs (
                access_log_id, request_id, hq_user_id, hq_officer_id, target_cell_id,
                action, search_ids_json, records_count, ip_address, accessed_at
            ) VALUES (?, ?, ?, ?, ?, 'records_viewed', ?, ?, ?, ?)
            """,
            (
                access_log_id,
                request_id,
                hq_admin.id,
                hq_admin.officer_id or "",
                req_row["target_cell_id"],
                json.dumps(search_ids),
                len(records),
                ip,
                now,
            ),
        )
        record_audit_event(
            conn,
            action="hq_inspection.records_viewed",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="info",
            target_type="cyber_cell",
            target_id=req_row["target_cell_id"],
            ip_address=ip,
            details={
                "request_id": request_id,
                "access_log_id": access_log_id,
                "scope_type": req_row["scope_type"],
                "records_count": len(records),
                "search_ids": search_ids[:50],
            },
        )

    return {
        "request": _format_inspection_row(req_row),
        "records_count": len(records),
        "records": records,
    }


@router.post("/hq/inspection-requests/{request_id}/export")
def export_approved_inspection_records(
    request_id: str,
    request: Request,
    hq_admin: OfficerProfile = Depends(require_permission("hq:inspection:view_approved")),
) -> dict[str, Any]:
    """Export a SHA-256-hashed JSON bundle of ONLY the approved inspection records."""
    db = request.app.state.db
    ip = get_client_ip(request)
    now = utc_now_iso()

    with db.connection() as conn:
        req_row = _assert_active_hq_grant(conn, request_id, hq_admin, ip)
        records = _fetch_scoped_cell_searches(conn, req_row)
        search_ids = [rec["search_id"] for rec in records]
        access_log_id = f"IAL-{uuid.uuid4().hex[:12].upper()}"

        bundle = {
            "access_log_id": access_log_id,
            "exported_at": now,
            "exported_by_officer_id": hq_admin.officer_id,
            "inspection_request": _format_inspection_row(req_row),
            "records_count": len(records),
            "records": records,
        }
        canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sha256_hash = hashlib.sha256(canonical).hexdigest()

        conn.execute(
            """
            INSERT INTO hq_inspection_access_logs (
                access_log_id, request_id, hq_user_id, hq_officer_id, target_cell_id,
                action, search_ids_json, records_count, sha256_hash, ip_address, accessed_at
            ) VALUES (?, ?, ?, ?, ?, 'records_exported', ?, ?, ?, ?, ?)
            """,
            (
                access_log_id,
                request_id,
                hq_admin.id,
                hq_admin.officer_id or "",
                req_row["target_cell_id"],
                json.dumps(search_ids),
                len(records),
                sha256_hash,
                ip,
                now,
            ),
        )
        record_audit_event(
            conn,
            action="hq_inspection.records_exported",
            actor_user_id=hq_admin.id,
            actor_officer_id=hq_admin.officer_id,
            actor_role=hq_admin.role.value,
            severity="warning",
            target_type="cyber_cell",
            target_id=req_row["target_cell_id"],
            ip_address=ip,
            details={
                "request_id": request_id,
                "access_log_id": access_log_id,
                "records_count": len(records),
                "sha256_hash": sha256_hash,
            },
        )

    return {
        "access_log_id": access_log_id,
        "sha256_hash": sha256_hash,
        "bundle": bundle,
    }


# ===========================================================================
# CYBER CELL ADMINISTRATION ENDPOINTS (/api/v1/cell/...)
# Strictly scoped to the authenticated Cell Admin's own server-side cyber_cell_id.
# ===========================================================================

@router.get("/cell/overview")
def cell_admin_overview(
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:searches:read_own_cell")),
) -> dict[str, Any]:
    """Return operational summary for the authenticated Cell Admin's own Cyber Cell only."""
    cell_id = _require_cell_membership(cell_admin)
    db = request.app.state.db
    with db.connection() as conn:
        cell = conn.execute("SELECT * FROM cyber_cells WHERE cell_id = ?", (cell_id,)).fetchone()
        if not cell:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned Cyber Cell not found.")
        off_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM officers WHERE cyber_cell_id = ?", (cell_id,)
        ).fetchone()["c"]
        search_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM osint_searches WHERE cyber_cell_id = ?", (cell_id,)
        ).fetchone()["c"]
        pending_req = conn.execute(
            "SELECT COUNT(*) AS c FROM hq_inspection_requests WHERE target_cell_id = ? AND status = 'pending'",
            (cell_id,),
        ).fetchone()["c"]
        active_req = conn.execute(
            "SELECT COUNT(*) AS c FROM hq_inspection_requests WHERE target_cell_id = ? AND status = 'approved'",
            (cell_id,),
        ).fetchone()["c"]

    return {
        "cell": _format_cell_row(cell, officer_count=int(off_cnt)),
        "officers_count": int(off_cnt),
        "searches_count": int(search_cnt),
        "pending_inspection_requests": int(pending_req),
        "active_inspection_grants": int(active_req),
    }


@router.get("/cell/officers", response_model=list[OfficerProfile])
def list_own_cell_officers(
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:manage_officers")),
) -> list[OfficerProfile]:
    """List ONLY officers belonging to the authenticated Cell Admin's own Cyber Cell."""
    cell_id = _require_cell_membership(cell_admin)
    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT * FROM officers WHERE cyber_cell_id = ? ORDER BY created_at DESC",
            (cell_id,),
        ).fetchall()
    return [row_to_officer_profile(r) for r in rows]


@router.get("/cell/searches")
def list_own_cell_osint_searches(
    request: Request,
    officer_id: Optional[str] = Query(default=None),
    module: Optional[str] = Query(default=None),
    search_id: Optional[str] = Query(default=None),
    cell_admin: OfficerProfile = Depends(require_permission("cell:searches:read_own_cell")),
) -> list[dict[str, Any]]:
    """Inspect OSINT search history strictly belonging to the Cell Admin's own Cyber Cell."""
    cell_id = _require_cell_membership(cell_admin)
    db = request.app.state.db
    clauses = ["cyber_cell_id = ?"]
    params: list[Any] = [cell_id]
    if officer_id:
        clauses.append("officer_id = ?")
        params.append(officer_id.strip())
    if module:
        clauses.append("module = ?")
        params.append(module.strip().lower())
    if search_id:
        clauses.append("search_id = ?")
        params.append(search_id.strip())

    with db.connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM osint_searches WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT 200",
            tuple(params),
        ).fetchall()
    return [_format_search_row(r, include_findings=False) for r in rows]


@router.get("/cell/inspection-requests")
def list_incoming_cell_inspection_requests(
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:inspection:decide")),
) -> list[dict[str, Any]]:
    """List incoming HQ inspection requests targeting ONLY the Cell Admin's own Cyber Cell."""
    cell_id = _require_cell_membership(cell_admin)
    db = request.app.state.db
    ip = get_client_ip(request)
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT * FROM hq_inspection_requests WHERE target_cell_id = ? ORDER BY created_at DESC",
            (cell_id,),
        ).fetchall()
        return [_format_inspection_row(_sync_expiry_if_needed(conn, r, ip)) for r in rows]


def _assert_cell_decision_authority(
    conn: Any, request_id: str, cell_admin: OfficerProfile, ip: str
) -> Any:
    cell_id = _require_cell_membership(cell_admin)
    row = conn.execute(
        "SELECT * FROM hq_inspection_requests WHERE request_id = ?", (request_id,)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inspection request not found.")
    if row["target_cell_id"] != cell_id:
        record_audit_event(
            conn,
            action="cell.cross_cell_access_denied",
            actor_user_id=cell_admin.id,
            actor_officer_id=cell_admin.officer_id,
            actor_role=cell_admin.role.value,
            severity="security_alert",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={
                "actor_cell_id": cell_id,
                "request_target_cell_id": row["target_cell_id"],
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-cell access denied: this request belongs to another Cyber Cell.",
        )
    if row["hq_requester_user_id"] == cell_admin.id:
        record_audit_event(
            conn,
            action="hq_inspection.self_approval_blocked",
            actor_user_id=cell_admin.id,
            actor_officer_id=cell_admin.officer_id,
            actor_role=cell_admin.role.value,
            severity="security_alert",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={"reason": "Cell Admin cannot decide their own HQ inspection request"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-approval prohibited: you cannot approve or reject your own HQ request.",
        )
    return row


@router.post("/cell/inspection-requests/{request_id}/approve")
def approve_hq_inspection_request(
    request_id: str,
    payload: InspectionDecisionRequest,
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:inspection:decide")),
) -> dict[str, Any]:
    """Approve an incoming HQ inspection request for own Cyber Cell with bounded duration."""
    db = request.app.state.db
    ip = get_client_ip(request)
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()

    with db.connection() as conn:
        row = _assert_cell_decision_authority(conn, request_id, cell_admin, ip)
        if row["status"] != "pending":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot approve request in status '{row['status']}'.",
            )
        hours = payload.approved_duration_hours or int(row["requested_duration_hours"])
        exp_iso = (now_dt + timedelta(hours=hours)).isoformat()

        conn.execute(
            """
            UPDATE hq_inspection_requests
            SET status = 'approved',
                decided_by_user_id = ?,
                decided_by_officer_id = ?,
                decision_note = ?,
                decided_at = ?,
                access_starts_at = ?,
                access_expires_at = ?,
                updated_at = ?
            WHERE request_id = ?
            """,
            (
                cell_admin.id,
                cell_admin.officer_id,
                payload.decision_note.strip(),
                now_iso,
                now_iso,
                exp_iso,
                now_iso,
                request_id,
            ),
        )
        record_audit_event(
            conn,
            action="hq_inspection.approved",
            actor_user_id=cell_admin.id,
            actor_officer_id=cell_admin.officer_id,
            actor_role=cell_admin.role.value,
            severity="warning",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={
                "target_cell_id": row["target_cell_id"],
                "hq_requester_officer_id": row["hq_requester_officer_id"],
                "approved_duration_hours": hours,
                "access_starts_at": now_iso,
                "access_expires_at": exp_iso,
                "decision_note": payload.decision_note.strip(),
            },
        )
        refreshed = conn.execute(
            "SELECT * FROM hq_inspection_requests WHERE request_id = ?", (request_id,)
        ).fetchone()
        return _format_inspection_row(refreshed)


@router.post("/cell/inspection-requests/{request_id}/reject")
def reject_hq_inspection_request(
    request_id: str,
    payload: InspectionDecisionRequest,
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:inspection:decide")),
) -> dict[str, Any]:
    """Reject an incoming HQ inspection request for own Cyber Cell with recorded decision."""
    db = request.app.state.db
    ip = get_client_ip(request)
    now_iso = utc_now_iso()

    with db.connection() as conn:
        row = _assert_cell_decision_authority(conn, request_id, cell_admin, ip)
        if row["status"] != "pending":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot reject request in status '{row['status']}'.",
            )
        conn.execute(
            """
            UPDATE hq_inspection_requests
            SET status = 'rejected',
                decided_by_user_id = ?,
                decided_by_officer_id = ?,
                decision_note = ?,
                decided_at = ?,
                updated_at = ?
            WHERE request_id = ?
            """,
            (
                cell_admin.id,
                cell_admin.officer_id,
                payload.decision_note.strip(),
                now_iso,
                now_iso,
                request_id,
            ),
        )
        record_audit_event(
            conn,
            action="hq_inspection.rejected",
            actor_user_id=cell_admin.id,
            actor_officer_id=cell_admin.officer_id,
            actor_role=cell_admin.role.value,
            severity="info",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={
                "target_cell_id": row["target_cell_id"],
                "hq_requester_officer_id": row["hq_requester_officer_id"],
                "decision_note": payload.decision_note.strip(),
            },
        )
        refreshed = conn.execute(
            "SELECT * FROM hq_inspection_requests WHERE request_id = ?", (request_id,)
        ).fetchone()
        return _format_inspection_row(refreshed)


@router.post("/cell/inspection-requests/{request_id}/revoke")
def revoke_hq_inspection_request(
    request_id: str,
    payload: RevokeInspectionRequest,
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:inspection:decide")),
) -> dict[str, Any]:
    """Immediately revoke an active HQ inspection access grant for own Cyber Cell."""
    db = request.app.state.db
    ip = get_client_ip(request)
    now_iso = utc_now_iso()

    with db.connection() as conn:
        row = _assert_cell_decision_authority(conn, request_id, cell_admin, ip)
        if row["status"] != "approved":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Only active 'approved' grants can be revoked (current: '{row['status']}').",
            )
        conn.execute(
            """
            UPDATE hq_inspection_requests
            SET status = 'revoked',
                revoked_by_user_id = ?,
                revoked_at = ?,
                revoke_reason = ?,
                updated_at = ?
            WHERE request_id = ?
            """,
            (cell_admin.id, now_iso, payload.reason.strip(), now_iso, request_id),
        )
        record_audit_event(
            conn,
            action="hq_inspection.revoked",
            actor_user_id=cell_admin.id,
            actor_officer_id=cell_admin.officer_id,
            actor_role=cell_admin.role.value,
            severity="warning",
            target_type="hq_inspection_request",
            target_id=request_id,
            ip_address=ip,
            details={
                "target_cell_id": row["target_cell_id"],
                "revoke_reason": payload.reason.strip(),
            },
        )
        refreshed = conn.execute(
            "SELECT * FROM hq_inspection_requests WHERE request_id = ?", (request_id,)
        ).fetchone()
        return _format_inspection_row(refreshed)


@router.get("/cell/access-history")
def list_own_cell_access_history(
    request: Request,
    cell_admin: OfficerProfile = Depends(require_permission("cell:access_history:read")),
) -> list[dict[str, Any]]:
    """Return HQ inspection record view and export logs targeting ONLY this Cell Admin's cell."""
    cell_id = _require_cell_membership(cell_admin)
    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM hq_inspection_access_logs
            WHERE target_cell_id = ?
            ORDER BY accessed_at DESC
            LIMIT 200
            """,
            (cell_id,),
        ).fetchall()
    return [
        {
            "access_log_id": r["access_log_id"],
            "request_id": r["request_id"],
            "hq_officer_id": r["hq_officer_id"],
            "target_cell_id": r["target_cell_id"],
            "action": r["action"],
            "search_ids": json.loads(r["search_ids_json"] or "[]"),
            "records_count": int(r["records_count"] or 0),
            "sha256_hash": r["sha256_hash"],
            "ip_address": r["ip_address"],
            "accessed_at": normalize_audit_timestamp(r["accessed_at"]),
        }
        for r in rows
    ]
