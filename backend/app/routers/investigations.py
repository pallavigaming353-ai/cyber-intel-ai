"""Investigation Case Workspace, Findings Verification, Timeline, Entity Graph & Logged Evidence Export."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.audit import normalize_audit_timestamp, record_audit_event
from app.database import utc_now_iso
from app.models import (
    CreateInvestigationRequest,
    InvestigationRecord,
    OfficerProfile,
    VerifyFindingRequest,
)
from app.osint.quality import (
    build_case_relationship_graph,
    detect_contradictions,
    extract_provenance,
    strip_provenance,
)
from app.rbac import get_client_ip, require_approved_officer, require_permission
from app.reporting.pdf_generator import render_case_report_pdf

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


def _normalize_run_row(r) -> dict[str, Any]:
    return {
        "run_id": r["run_id"],
        "case_id": r["case_id"],
        "officer_id": r["officer_id"],
        "identifier_type": r["identifier_type"],
        "identifier_value": r["identifier_value"],
        "lawful_purpose": r["lawful_purpose"],
        "modules_requested": json.loads(r["modules_requested_json"]),
        "sources_consulted": json.loads(r["sources_consulted_json"]),
        "findings_count": r["findings_count"],
        "status": r["status"],
        "created_at": normalize_audit_timestamp(r["created_at"]),
    }


def _normalize_finding_row(f) -> dict[str, Any]:
    raw_dict = dict(f)
    raw_data = json.loads(f["data_json"] or "{}")
    raw_dict["data"] = raw_data
    prov = extract_provenance(raw_dict)
    return {
        "finding_id": f["finding_id"],
        "run_id": f["run_id"],
        "case_id": f["case_id"],
        "officer_id": f["officer_id"],
        "module": f["module"],
        "category": f["category"],
        "source_name": f["source_name"],
        "source_url": f["source_url"],
        "collected_at": normalize_audit_timestamp(f["collected_at"]),
        "data_status": f["data_status"],
        "confidence": f["confidence"],
        "verification_status": f["verification_status"],
        "summary": f["summary"],
        "data": strip_provenance(raw_data),
        "evidence_sha256": prov["evidence_sha256"],
        "evidence_classification": prov["evidence_classification"],
        "source_reliability": prov["source_reliability"],
        "match_reasoning": prov["match_reasoning"],
        "false_positive_warnings": prov["false_positive_warnings"],
        "is_duplicate": bool(prov.get("is_duplicate", False)),
        "duplicate_of_finding_id": prov.get("duplicate_of_finding_id"),
        "verified_by_officer_id": prov.get("verified_by_officer_id"),
        "verified_at": prov.get("verified_at"),
        "verification_note": prov.get("verification_note"),
    }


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
    """Return all OSINT runs, source-backed findings, provenance hashes, and contradictions."""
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

    norm_findings = [_normalize_finding_row(f) for f in findings]
    contradictions = detect_contradictions(list(reversed(norm_findings)))
    return {
        "case": _row_to_case(case_row).model_dump(),
        "runs": [_normalize_run_row(r) for r in runs],
        "findings": norm_findings,
        "contradictions": contradictions,
    }


@router.patch("/{case_id}/findings/{finding_id}/verify")
def verify_case_finding(
    case_id: str,
    finding_id: str,
    payload: VerifyFindingRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("evidence:manage")),
) -> dict[str, Any]:
    """Record officer verification (`verified`, `rejected`, or `unverified`) with audit trail."""
    db = request.app.state.db
    now = utc_now_iso()
    ip = get_client_ip(request)

    with db.connection() as conn:
        case_row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        _assert_case_access(conn, case_row, officer, request)

        finding_row = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? AND finding_id = ?",
            (case_id, finding_id),
        ).fetchone()
        if not finding_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

        raw_data = json.loads(finding_row["data_json"] or "{}")
        prov = extract_provenance({**dict(finding_row), "data": raw_data})
        prov["verified_by_officer_id"] = officer.officer_id
        prov["verified_at"] = now
        prov["verification_note"] = payload.verification_note.strip()
        updated_data = {**strip_provenance(raw_data), "_provenance": prov}

        conn.execute(
            """
            UPDATE osint_findings
            SET verification_status = ?, data_json = ?
            WHERE case_id = ? AND finding_id = ?
            """,
            (
                payload.verification_status,
                json.dumps(updated_data, sort_keys=True),
                case_id,
                finding_id,
            ),
        )
        record_audit_event(
            conn,
            action="evidence.verification_updated",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="osint_finding",
            target_id=finding_id,
            ip_address=ip,
            details={
                "case_id": case_id,
                "previous_status": finding_row["verification_status"],
                "new_status": payload.verification_status,
                "verification_note": payload.verification_note.strip(),
                "evidence_sha256": prov["evidence_sha256"],
            },
        )
        refreshed = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? AND finding_id = ?",
            (case_id, finding_id),
        ).fetchone()

    return _normalize_finding_row(refreshed)


@router.get("/{case_id}/timeline")
def get_case_timeline(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Return a chronological investigation timeline merging case events, OSINT runs, findings, and exports."""
    db = request.app.state.db
    with db.connection() as conn:
        case_row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        _assert_case_access(conn, case_row, officer, request)

        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE case_id = ? ORDER BY created_at ASC", (case_id,)
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? ORDER BY collected_at ASC", (case_id,)
        ).fetchall()
        exports = conn.execute(
            "SELECT * FROM export_logs WHERE case_id = ? ORDER BY exported_at ASC", (case_id,)
        ).fetchall()
        verifications = conn.execute(
            """
            SELECT * FROM audit_logs
            WHERE action = 'evidence.verification_updated'
            ORDER BY seq ASC
            """
        ).fetchall()

    events: list[dict[str, Any]] = [
        {
            "timestamp": normalize_audit_timestamp(case_row["created_at"]),
            "event_type": "case_opened",
            "actor_officer_id": case_row["owner_officer_id"],
            "title": f"Case {case_row['case_id']} opened ({case_row['case_reference']})",
            "details": {
                "identifier_type": case_row["identifier_type"],
                "identifier_value": case_row["identifier_value"],
                "lawful_purpose": case_row["lawful_purpose"],
            },
        }
    ]
    for r in runs:
        events.append(
            {
                "timestamp": normalize_audit_timestamp(r["created_at"]),
                "event_type": "osint_run",
                "actor_officer_id": r["officer_id"],
                "title": f"OSINT run {r['run_id']} ({r['status']}) on {r['identifier_value']}",
                "details": {
                    "run_id": r["run_id"],
                    "modules": json.loads(r["modules_requested_json"]),
                    "sources_consulted": json.loads(r["sources_consulted_json"]),
                    "findings_count": r["findings_count"],
                },
            }
        )
    for f in findings:
        nf = _normalize_finding_row(f)
        events.append(
            {
                "timestamp": nf["collected_at"],
                "event_type": "finding_collected",
                "actor_officer_id": nf["officer_id"],
                "title": f"{nf['source_name']} ({nf['data_status'].upper()})",
                "details": {
                    "finding_id": nf["finding_id"],
                    "module": nf["module"],
                    "category": nf["category"],
                    "evidence_classification": nf["evidence_classification"],
                    "evidence_sha256": nf["evidence_sha256"],
                    "is_duplicate": nf["is_duplicate"],
                },
            }
        )
    for v in verifications:
        det = json.loads(v["details_json"] or "{}")
        if det.get("case_id") == case_id:
            events.append(
                {
                    "timestamp": normalize_audit_timestamp(v["timestamp"]),
                    "event_type": "evidence_verification",
                    "actor_officer_id": v["actor_officer_id"],
                    "title": f"Finding {v['target_id']} marked {det.get('new_status')}",
                    "details": det,
                }
            )
    for e in exports:
        events.append(
            {
                "timestamp": normalize_audit_timestamp(e["exported_at"]),
                "event_type": "report_exported",
                "actor_officer_id": e["officer_id"],
                "title": f"Case report exported ({str(e['export_format']).upper()})",
                "details": {
                    "export_id": e["export_id"],
                    "export_format": e["export_format"],
                    "sha256_hash": e["sha256_hash"],
                },
            }
        )

    events.sort(key=lambda item: item["timestamp"])
    return {
        "case_id": case_id,
        "total_events": len(events),
        "events": events,
    }


@router.get("/{case_id}/graph")
def get_case_relationship_graph(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Return a normalized entity relationship graph derived from source-backed findings."""
    db = request.app.state.db
    with db.connection() as conn:
        case_row = conn.execute(
            "SELECT * FROM investigations WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not case_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        _assert_case_access(conn, case_row, officer, request)

        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? ORDER BY collected_at ASC",
            (case_id,),
        ).fetchall()

    norm_findings = [_normalize_finding_row(f) for f in findings]
    return build_case_relationship_graph(case_row=dict(case_row), findings=norm_findings)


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

        norm_runs = [_normalize_run_row(r) for r in runs]
        norm_findings = [_normalize_finding_row(f) for f in findings]
        contradictions = detect_contradictions(norm_findings)

        bundle = {
            "export_id": export_id,
            "generated_at": now,
            "exported_by_officer_id": officer.officer_id,
            "case": _row_to_case(case_row).model_dump(),
            "runs": norm_runs,
            "findings": norm_findings,
            "contradictions": contradictions,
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


@router.post("/{case_id}/export/pdf")
def export_case_report_pdf(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("reports:export")),
) -> Response:
    """Generate a SHA-256-hashed PDF case intelligence report and log the export."""
    db = request.app.state.db
    now = utc_now_iso()
    export_id = f"EXP-{uuid.uuid4().hex[:12].upper()}"
    ip = get_client_ip(request)
    limitations_notice = (
        "OSINT findings reflect publicly accessible sources at collection time and are "
        "unverified unless explicitly marked verified by the investigating officer."
    )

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

        norm_runs = [_normalize_run_row(r) for r in runs]
        norm_findings = [_normalize_finding_row(f) for f in findings]
        contradictions = detect_contradictions(norm_findings)
        graph_summary = build_case_relationship_graph(case_row=dict(case_row), findings=norm_findings)

        pdf_bytes = render_case_report_pdf(
            export_id=export_id,
            generated_at=now,
            exported_by_officer_id=officer.officer_id or "",
            case=_row_to_case(case_row).model_dump(),
            runs=norm_runs,
            findings=norm_findings,
            contradictions=contradictions,
            graph_summary=graph_summary,
            limitations_notice=limitations_notice,
        )
        sha256_hash = hashlib.sha256(pdf_bytes).hexdigest()

        conn.execute(
            """
            INSERT INTO export_logs (
                export_id, case_id, officer_user_id, officer_id,
                export_format, sha256_hash, ip_address, exported_at
            ) VALUES (?, ?, ?, ?, 'pdf', ?, ?, ?)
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
                "export_format": "pdf",
                "sha256_hash": sha256_hash,
            },
        )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{case_id}_{export_id}.pdf"',
            "X-Export-ID": export_id,
            "X-Report-SHA256": sha256_hash,
        },
    )
