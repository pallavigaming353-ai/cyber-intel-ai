"""Versioned OSINT Engine, Evidence Vault, Correlation Graph, Timeline & Reporting APIs.

Every case-scoped endpoint enforces consistent case-level access control
(`owner`, `shared_with`, `department` for senior officers, or `investigations:read_all`)
and logs security alerts on unauthorized cross-case attempts.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.audit import record_audit_event
from app.correlation.engine import get_case_graph, get_case_timeline
from app.database import utc_now_iso
from app.models import IdentifierType, OfficerProfile
from app.osint.orchestrator import RateLimitExceededError
from app.rbac import get_client_ip, require_approved_officer, require_permission
from app.reporting.pdf_generator import build_json_report, render_case_report_pdf
from app.routers.investigations import _can_access_case, _row_to_case

router = APIRouter(tags=["OSINT Intelligence Engine"])


class OSINTPlanPayload(BaseModel):
    identifier_type: IdentifierType
    identifier_value: str = Field(..., min_length=2, max_length=300)
    providers: Optional[list[str]] = Field(default=None, max_length=20)
    use_mock: bool = False


class StartRunPayload(BaseModel):
    identifier_type: Optional[IdentifierType] = None
    identifier_value: Optional[str] = Field(default=None, max_length=300)
    lawful_purpose: Optional[str] = Field(default=None, min_length=5, max_length=1000)
    providers: Optional[list[str]] = Field(default=None, max_length=20)
    use_mock: bool = False


class VerifyObservationPayload(BaseModel):
    verification_status: Literal["verified", "rejected", "unverified"]
    note: str = Field(default="", max_length=500)


class UploadEvidencePayload(BaseModel):
    artifact_name: str = Field(..., min_length=1, max_length=120)
    artifact_type: str = Field(default="public_document", max_length=64)
    content_type: str = Field(default="text/plain", max_length=120)
    content_text: str = Field(..., min_length=1, max_length=1000000)
    source_name: str = Field(..., min_length=2, max_length=140)
    source_url: str = Field(default="", max_length=500)


def _load_authorized_case(case_id: str, officer: OfficerProfile, request: Request) -> dict:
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
                details={"path": str(request.url.path)},
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you are not authorised for this investigation.",
            )
        return _row_to_case(row).model_dump()


# ---------------------------------------------------------------------------
# Provider Discovery & Planning
# ---------------------------------------------------------------------------

@router.get("/osint/providers")
def list_providers(
    request: Request,
    _officer: OfficerProfile = Depends(require_approved_officer),
):
    """List all registered OSINT providers and real configuration/tool availability (never exposes keys)."""
    orch = request.app.state.osint_orchestrator
    health_items = orch.registry.list_health(request.app.state.settings, tool_runner=orch.tool_runner)
    return {
        "providers": [h.__dict__ for h in health_items],
        "cli_tools": orch.tool_runner.health_all(),
    }


@router.post("/osint/plan")
def preview_investigation_plan(
    payload: OSINTPlanPayload,
    request: Request,
    _officer: OfficerProfile = Depends(require_permission("osint:run")),
):
    """Validate target identifier and preview which providers would execute."""
    orch = request.app.state.osint_orchestrator
    try:
        return orch.build_plan(
            payload.identifier_type.value,
            payload.identifier_value,
            requested_providers=payload.providers,
            use_mock=payload.use_mock,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Case-Scoped OSINT Runs & Observations
# ---------------------------------------------------------------------------

@router.post("/investigations/{case_id}/osint/runs", status_code=status.HTTP_201_CREATED)
def start_osint_run(
    case_id: str,
    payload: StartRunPayload,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("osint:run")),
):
    """Execute a multi-provider OSINT investigation run tied to an authorised case."""
    case = _load_authorized_case(case_id, officer, request)
    orch = request.app.state.osint_orchestrator

    id_type = payload.identifier_type.value if payload.identifier_type else case["identifier_type"]
    id_val = payload.identifier_value.strip() if payload.identifier_value else case["identifier_value"]
    purpose = payload.lawful_purpose.strip() if payload.lawful_purpose else case["lawful_purpose"]

    try:
        return orch.execute_run(
            case_id=case_id,
            identifier_type=id_type,
            raw_value=id_val,
            lawful_purpose=purpose,
            officer_user_id=officer.id,
            officer_id=officer.officer_id or "",
            requested_providers=payload.providers,
            use_mock=payload.use_mock,
            ip_address=get_client_ip(request),
        )
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/investigations/{case_id}/osint/runs")
def list_case_runs(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    """List all OSINT investigation runs for an authorised case."""
    _load_authorized_case(case_id, officer, request)
    return request.app.state.osint_orchestrator.list_runs_for_case(case_id)


@router.get("/investigations/{case_id}/osint/runs/{run_id}")
def get_case_run_detail(
    case_id: str,
    run_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    """Retrieve status, provider executions, and normalized observations for a run."""
    _load_authorized_case(case_id, officer, request)
    run = request.app.state.osint_orchestrator.get_run(run_id)
    if not run or run["case_id"] != case_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found.")
    return run


@router.post("/investigations/{case_id}/osint/runs/{run_id}/cancel")
def cancel_case_run(
    case_id: str,
    run_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("osint:run")),
):
    """Request cancellation of a running OSINT investigation run."""
    _load_authorized_case(case_id, officer, request)
    orch = request.app.state.osint_orchestrator
    run = orch.get_run(run_id)
    if not run or run["case_id"] != case_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found.")
    orch.cancel_run(run_id)
    return {"run_id": run_id, "cancel_requested": True}


@router.post("/investigations/{case_id}/osint/runs/{run_id}/retry", status_code=status.HTTP_201_CREATED)
def retry_case_run(
    case_id: str,
    run_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("osint:run")),
):
    """Retry a previous run with the same target and providers."""
    _load_authorized_case(case_id, officer, request)
    orch = request.app.state.osint_orchestrator
    prev = orch.get_run(run_id)
    if not prev or prev["case_id"] != case_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found.")
    try:
        return orch.execute_run(
            case_id=case_id,
            identifier_type=prev["identifier_type"],
            raw_value=prev["identifier_value"],
            lawful_purpose=prev["lawful_purpose"],
            officer_user_id=officer.id,
            officer_id=officer.officer_id or "",
            requested_providers=prev["providers_requested"],
            use_mock=prev["use_mock"],
            ip_address=get_client_ip(request),
        )
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc


@router.get("/investigations/{case_id}/observations")
def list_case_observations(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    """List all normalized observations for an authorised case."""
    _load_authorized_case(case_id, officer, request)
    return request.app.state.osint_orchestrator.list_observations_for_case(case_id)


@router.patch("/investigations/{case_id}/observations/{observation_id}/verify")
def verify_observation(
    case_id: str,
    observation_id: str,
    payload: VerifyObservationPayload,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("evidence:manage")),
):
    """Analyst verification of an observation (separate from automated collection)."""
    _load_authorized_case(case_id, officer, request)
    db = request.app.state.db
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM osint_observations WHERE id = ? AND case_id = ?",
            (observation_id, case_id),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Observation not found.")
        conn.execute(
            "UPDATE osint_observations SET verification_status = ? WHERE id = ?",
            (payload.verification_status, observation_id),
        )
        record_audit_event(
            conn,
            action="observation.verified",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="observation",
            target_id=observation_id,
            ip_address=get_client_ip(request),
            details={
                "case_id": case_id,
                "status": payload.verification_status,
                "note": payload.note,
            },
        )
        updated = conn.execute(
            "SELECT * FROM osint_observations WHERE id = ?", (observation_id,)
        ).fetchone()
        return request.app.state.osint_orchestrator._obs_row_to_dict(updated)


# ---------------------------------------------------------------------------
# Evidence Vault
# ---------------------------------------------------------------------------

@router.get("/investigations/{case_id}/evidence")
def list_evidence(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    _load_authorized_case(case_id, officer, request)
    return request.app.state.evidence_vault.list_for_case(case_id)


@router.post("/investigations/{case_id}/evidence", status_code=status.HTTP_201_CREATED)
def store_public_evidence(
    case_id: str,
    payload: UploadEvidencePayload,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("evidence:manage")),
):
    _load_authorized_case(case_id, officer, request)
    try:
        return request.app.state.evidence_vault.store_artifact(
            case_id=case_id,
            artifact_name=payload.artifact_name,
            artifact_type=payload.artifact_type,
            content_type=payload.content_type,
            raw_bytes=payload.content_text.encode("utf-8"),
            source_name=payload.source_name,
            source_url=payload.source_url,
            acquisition_method="manual_public_artifact",
            collected_by_user_id=officer.id,
            collected_by_officer_id=officer.officer_id or "",
            ip_address=get_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/investigations/{case_id}/evidence/{evidence_id}/verify")
def verify_evidence_integrity(
    case_id: str,
    evidence_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    _load_authorized_case(case_id, officer, request)
    try:
        meta, _content, intact = request.app.state.evidence_vault.read_and_verify(case_id, evidence_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return {
        "evidence_id": evidence_id,
        "sha256_hash": meta["sha256_hash"],
        "intact": intact,
        "byte_size": meta["byte_size"],
    }


@router.get("/investigations/{case_id}/evidence/{evidence_id}/download")
def download_evidence(
    case_id: str,
    evidence_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    _load_authorized_case(case_id, officer, request)
    try:
        meta, content, intact = request.app.state.evidence_vault.read_and_verify(case_id, evidence_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    if not intact:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence integrity check failed (hash mismatch or missing blob).",
        )
    return Response(
        content=content,
        media_type=meta["content_type"] or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{meta["artifact_name"]}"',
            "X-Evidence-SHA256": meta["sha256_hash"],
        },
    )


# ---------------------------------------------------------------------------
# Correlation Graph & Timeline
# ---------------------------------------------------------------------------

@router.get("/investigations/{case_id}/graph")
def get_investigation_graph(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    _load_authorized_case(case_id, officer, request)
    return get_case_graph(request.app.state.db, case_id)


@router.get("/investigations/{case_id}/timeline")
def get_investigation_timeline(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
):
    _load_authorized_case(case_id, officer, request)
    return {"case_id": case_id, "events": get_case_timeline(request.app.state.db, case_id)}


# ---------------------------------------------------------------------------
# Report Generation (JSON & PDF)
# ---------------------------------------------------------------------------

def _assemble_report(case_id: str, request: Request, officer: OfficerProfile, fmt: str):
    case = _load_authorized_case(case_id, officer, request)
    orch = request.app.state.osint_orchestrator
    vault = request.app.state.evidence_vault
    report_id = f"CIA-RPT-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now_iso()
    report_data = build_json_report(
        report_id=report_id,
        generated_at=now,
        generated_by_officer_id=officer.officer_id or "",
        case=case,
        runs=orch.list_runs_for_case(case_id),
        observations=orch.list_observations_for_case(case_id),
        evidence=vault.list_for_case(case_id),
        graph=get_case_graph(request.app.state.db, case_id),
        timeline=get_case_timeline(request.app.state.db, case_id),
    )
    return report_id, now, report_data


def _record_report(request: Request, officer: OfficerProfile, case_id: str, report_id: str, fmt: str, raw_bytes: bytes, now: str) -> str:
    digest = hashlib.sha256(raw_bytes).hexdigest()
    with request.app.state.db.connection() as conn:
        conn.execute(
            """
            INSERT INTO case_reports (
                report_id, case_id, format, generated_by_user_id,
                generated_by_officer_id, sha256_hash, byte_size, generated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_id,
                case_id,
                fmt,
                officer.id,
                officer.officer_id or "",
                digest,
                len(raw_bytes),
                now,
            ),
        )
        record_audit_event(
            conn,
            action=f"report.exported_{fmt}",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="case_report",
            target_id=report_id,
            ip_address=get_client_ip(request),
            details={"case_id": case_id, "sha256": digest, "byte_size": len(raw_bytes)},
        )
    return digest


@router.get("/investigations/{case_id}/reports/json")
def export_report_json(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("reports:export")),
):
    report_id, now, report_data = _assemble_report(case_id, request, officer, "json")
    raw = json.dumps(report_data, indent=2, sort_keys=True, default=str).encode("utf-8")
    digest = _record_report(request, officer, case_id, report_id, "json", raw, now)
    return Response(
        content=raw,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{case_id}_{report_id}.json"',
            "X-Report-SHA256": digest,
        },
    )


@router.get("/investigations/{case_id}/reports/pdf")
def export_report_pdf(
    case_id: str,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("reports:export")),
):
    report_id, now, report_data = _assemble_report(case_id, request, officer, "pdf")
    pdf_bytes = render_case_report_pdf(report_data)
    digest = _record_report(request, officer, case_id, report_id, "pdf", pdf_bytes, now)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{case_id}_{report_id}.pdf"',
            "X-Report-SHA256": digest,
        },
    )
