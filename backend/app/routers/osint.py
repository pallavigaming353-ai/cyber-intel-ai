"""Phase 3 OSINT Execution, Intelligence Planning & Module Catalog API endpoints."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import normalize_audit_timestamp, record_audit_event
from app.database import utc_now_iso
from app.models import (
    DataStatus,
    DirectOSINTSearchRequest,
    OSINTFindingRecord,
    OSINTPlanRequest,
    OSINTRunResponse,
    OfficerProfile,
    RunOSINTRequest,
)
from app.osint.engine import RateLimitExceededError
from app.osint.quality import (
    detect_contradictions,
    extract_provenance,
    strip_provenance,
)
from app.rbac import get_client_ip, require_approved_officer, require_permission

router = APIRouter(tags=["OSINT Intelligence Engine"])


@router.get("/osint/modules")
def list_osint_modules(
    request: Request,
    _officer: OfficerProfile = Depends(require_approved_officer),
) -> list[dict[str, Any]]:
    """Return available OSINT modules, live vs adapter-ready status, and compliance notices."""
    return request.app.state.osint_engine.list_modules()


@router.post("/osint/plan")
def plan_osint_collection(
    payload: OSINTPlanRequest,
    request: Request,
    _officer: OfficerProfile = Depends(require_approved_officer),
) -> dict[str, Any]:
    """Validate an investigative target and produce an ordered lawful OSINT collection plan."""
    try:
        return request.app.state.osint_engine.plan(
            target=payload.identifier_value,
            identifier_type=payload.identifier_type.value if payload.identifier_type else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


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
    duplicate_count = 0
    contradictions: list[dict[str, Any]] = []

    with db.connection() as conn:
        # Load prior findings in this case for duplicate & contradiction detection
        prior_rows = conn.execute(
            "SELECT * FROM osint_findings WHERE case_id = ? ORDER BY collected_at ASC",
            (case_id,),
        ).fetchall()
        prior_hash_index: dict[tuple[str, str, str, str], str] = {}
        all_case_findings_for_analysis: list[dict[str, Any]] = []
        for pr in prior_rows:
            pr_dict = dict(pr)
            pr_dict["data"] = json.loads(pr["data_json"] or "{}")
            prov = extract_provenance(pr_dict)
            key = (pr["module"], pr["category"], pr["source_name"], prov["evidence_sha256"])
            prior_hash_index.setdefault(key, pr["finding_id"])
            all_case_findings_for_analysis.append(pr_dict)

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
            dup_key = (f.module, f.category, f.source_name, f.evidence_sha256)
            dup_of = prior_hash_index.get(dup_key)
            is_dup = dup_of is not None
            if is_dup:
                duplicate_count += 1
            else:
                prior_hash_index[dup_key] = fid

            provenance_block = {
                "evidence_sha256": f.evidence_sha256,
                "evidence_classification": f.evidence_classification,
                "source_reliability": f.source_reliability,
                "match_reasoning": f.match_reasoning,
                "false_positive_warnings": f.false_positive_warnings,
                "is_duplicate": is_dup,
                "duplicate_of_finding_id": dup_of,
            }
            persisted_data = {**strip_provenance(f.data), "_provenance": provenance_block}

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
                    json.dumps(persisted_data, sort_keys=True),
                ),
            )
            record = OSINTFindingRecord(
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
                data=strip_provenance(f.data),
                evidence_sha256=f.evidence_sha256,
                evidence_classification=f.evidence_classification,
                source_reliability=f.source_reliability,
                match_reasoning=f.match_reasoning,
                false_positive_warnings=f.false_positive_warnings,
                is_duplicate=is_dup,
                duplicate_of_finding_id=dup_of,
            )
            stored_findings.append(record)
            all_case_findings_for_analysis.append(
                {
                    "finding_id": fid,
                    "module": f.module,
                    "category": f.category,
                    "source_name": f.source_name,
                    "source_url": f.source_url,
                    "data_status": f.data_status.value,
                    "summary": f.summary,
                    "data": persisted_data,
                }
            )

        contradictions = detect_contradictions(all_case_findings_for_analysis)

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
                "duplicate_findings": duplicate_count,
                "contradictions_detected": len(contradictions),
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

    classification_counts = {"verified_fact": 0, "indicator": 0, "hypothesis": 0}
    for sf in stored_findings:
        classification_counts[sf.evidence_classification] = (
            classification_counts.get(sf.evidence_classification, 0) + 1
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
        quality_summary={
            "classification_counts": classification_counts,
            "duplicate_findings_count": duplicate_count,
            "contradictions_count": len(contradictions),
            "contradictions": contradictions,
        },
    )


def mask_target_identifier(module: str, target: str) -> str:
    """Return a privacy-preserving masked representation of the target for activity logs."""
    val = (target or "").strip()
    if not val:
        return "***"
    if module == "email" and "@" in val:
        local, dom = val.split("@", 1)
        masked_local = (local[0] + "***") if len(local) > 1 else "***"
        return f"{masked_local}@{dom}"
    if module == "phone":
        digits = "".join(ch for ch in val if ch.isdigit() or ch == "+")
        if len(digits) >= 6:
            return f"{digits[:3]}******{digits[-4:]}"
        return "***"
    if module == "ip":
        if "." in val:
            parts = val.split(".")
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.*.*"
        if ":" in val:
            parts = val.split(":")
            return f"{parts[0]}:{parts[1]}:****"
    if len(val) <= 4:
        return val[0] + "***"
    return f"{val[:3]}***{val[-3:]}"


@router.post("/osint/search")
def execute_direct_osint_search(
    payload: DirectOSINTSearchRequest,
    request: Request,
    officer: OfficerProfile = Depends(require_permission("osint:run")),
) -> dict[str, Any]:
    """Execute a lawful OSINT search without requiring a Case ID or investigation registration.

    Automatically records server-side authenticated Officer ID, Cyber Cell ID,
    unique sequential Search ID (CIA-OSINT-YYYY-NNNNNN), masked target identifier,
    execution status, sources, and evidence references.
    """
    db = request.app.state.db
    engine = request.app.state.osint_engine
    ip = get_client_ip(request)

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
                target_type="osint_search",
                target_id=officer.cyber_cell_id or "hq",
                ip_address=ip,
                details={"reason": str(exc)},
            )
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
                record_audit_event(
                    conn,
                    action="osint.unauthorized_case_run_blocked",
                    actor_user_id=officer.id,
                    actor_officer_id=officer.officer_id,
                    actor_role=officer.role.value,
                    severity="security_alert",
                    target_type="investigation",
                    target_id=associated_case_id,
                    ip_address=ip,
                    details={"owner_officer_id": case_row["owner_officer_id"]},
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied: you are not authorised to associate searches with this investigation.",
                )

    target_value = payload.identifier_value.strip()
    mod_name = payload.module.value

    try:
        findings = engine.execute(modules=[mod_name], target=target_value)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    now = utc_now_iso()
    masked_target = mask_target_identifier(mod_name, target_value)
    target_sha256 = hashlib.sha256(target_value.lower().encode("utf-8")).hexdigest()
    sources_consulted = sorted({f.source_name for f in findings})
    any_unavail = any(f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings)
    all_unavail = all(f.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED) for f in findings)
    exec_status = "failed" if all_unavail else ("partial" if any_unavail else "completed")

    evidence_refs: list[dict[str, Any]] = []
    serialized_findings: list[dict[str, Any]] = []
    for f in findings:
        evidence_refs.append(
            {
                "source_name": f.source_name,
                "source_url": f.source_url,
                "evidence_sha256": f.evidence_sha256,
                "data_status": f.data_status.value,
                "evidence_classification": f.evidence_classification,
            }
        )
        serialized_findings.append(
            {
                "module": f.module,
                "category": f.category,
                "source_name": f.source_name,
                "source_url": f.source_url,
                "collected_at": f.collected_at,
                "data_status": f.data_status.value,
                "confidence": f.confidence,
                "verification_status": f.verification_status,
                "summary": f.summary,
                "data": strip_provenance(f.data),
                "evidence_sha256": f.evidence_sha256,
                "evidence_classification": f.evidence_classification,
                "source_reliability": f.source_reliability,
                "match_reasoning": f.match_reasoning,
                "false_positive_warnings": f.false_positive_warnings,
            }
        )

    with db.connection() as conn:
        search_id = db.generate_next_search_id(conn)
        conn.execute(
            """
            INSERT INTO osint_searches (
                search_id, officer_user_id, officer_id, cyber_cell_id, case_id,
                module, masked_target, target_sha256, status,
                sources_json, evidence_refs_json, findings_count, findings_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                search_id,
                officer.id,
                officer.officer_id or "",
                officer.cyber_cell_id,
                associated_case_id,
                mod_name,
                masked_target,
                target_sha256,
                exec_status,
                json.dumps(sources_consulted),
                json.dumps(evidence_refs),
                len(serialized_findings),
                json.dumps(serialized_findings),
                now,
            ),
        )
        record_audit_event(
            conn,
            action="osint.direct_search_executed",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="osint_search",
            target_id=search_id,
            ip_address=ip,
            details={
                "search_id": search_id,
                "cyber_cell_id": officer.cyber_cell_id,
                "module": mod_name,
                "masked_target": masked_target,
                "status": exec_status,
                "sources_consulted": sources_consulted,
                "findings_count": len(serialized_findings),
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
                details={"queries_last_60s": recent_count, "search_id": search_id},
            )

    return {
        "search_id": search_id,
        "officer_id": officer.officer_id,
        "cyber_cell_id": officer.cyber_cell_id,
        "module": mod_name,
        "masked_target": masked_target,
        "status": exec_status,
        "sources_consulted": sources_consulted,
        "evidence_references": evidence_refs,
        "findings_count": len(serialized_findings),
        "created_at": now,
        "findings": serialized_findings,
    }


@router.get("/osint/my-searches")
def list_my_osint_searches(
    request: Request,
    officer: OfficerProfile = Depends(require_approved_officer),
) -> list[dict[str, Any]]:
    """List the authenticated officer's own direct OSINT search history."""
    db = request.app.state.db
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT * FROM osint_searches WHERE officer_user_id = ? ORDER BY created_at DESC LIMIT 100",
            (officer.id,),
        ).fetchall()
    return [
        {
            "search_id": r["search_id"],
            "officer_id": r["officer_id"],
            "cyber_cell_id": r["cyber_cell_id"],
            "module": r["module"],
            "masked_target": r["masked_target"],
            "status": r["status"],
            "sources_consulted": json.loads(r["sources_json"] or "[]"),
            "evidence_references": json.loads(r["evidence_refs_json"] or "[]"),
            "findings_count": r["findings_count"],
            "created_at": normalize_audit_timestamp(r["created_at"]),
        }
        for r in rows
    ]
