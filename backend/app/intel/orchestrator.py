"""Central Multi-Tool Intelligence Orchestrator.

Coordinates:
  - Existing Phase 2 lawful OSINT engine (`OSINTOrchestrator`)
  - Priority 0 Threat Intelligence Platforms (IntelOwl, OpenCTI, MISP)
  - Priority 1 Isolated Workers (Subfinder passive, BBOT passive, Nuclei strictly authorised active)
  - Cross-Source Correlation Engine
  - Persistent Cell-Isolated Knowledge Graph
  - Evidence-Backed Investigative Reasoning & Report Generator

Guarantees:
  - Supports all 8 identifier types: phone, email, username, profile_url, domain, ip, url, file_hash.
  - Automatic CIA-OSINT-YYYY-NNNNNN Search ID, server-side Officer ID & Cyber Cell ID attribution.
  - Optional Case ID (never required for ordinary investigations).
  - Failure isolation & partial results: one failing/rate-limited/not-configured tool never aborts others.
  - Job cancellation support.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import httpx

from app.audit import record_audit_event
from app.config import Settings
from app.database import Database, utc_now_iso
from app.intel.adapters_p0 import (
    AdapterExecutionOutput,
    IntelOwlAdapter,
    MISPAdapter,
    OpenCTIAdapter,
)
from app.intel.adapters_p1 import (
    BBOTWorkerAdapter,
    NucleiActiveWorkerAdapter,
    SubfinderWorkerAdapter,
)
from app.intel.correlation import correlate_evidence
from app.intel.knowledge_graph import KnowledgeGraphService
from app.intel.reasoning import generate_investigative_report
from app.intel.schema import (
    NormalizedEvidenceRecord,
    detect_identifier_type,
    legacy_finding_to_evidence,
    mask_intel_target,
)
from app.intel.workers import IsolatedWorkerClient
from app.models import OfficerProfile
from app.osint.engine import OSINTOrchestrator

# Typed Task Registry mapping each of the 8 target types to its default passive tool pipeline
TYPED_TASK_REGISTRY: dict[str, list[dict[str, str]]] = {
    "domain": [
        {"tool": "osint:domain", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "subfinder", "worker_type": "passive_recon_worker", "mode": "passive"},
        {"tool": "bbot", "worker_type": "passive_recon_worker", "mode": "passive"},
        {"tool": "intelowl", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "misp", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "ip": [
        {"tool": "osint:ip", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "bbot", "worker_type": "passive_recon_worker", "mode": "passive"},
        {"tool": "intelowl", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "misp", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "url": [
        {"tool": "osint:domain", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "subfinder", "worker_type": "passive_recon_worker", "mode": "passive"},
        {"tool": "bbot", "worker_type": "passive_recon_worker", "mode": "passive"},
        {"tool": "intelowl", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "misp", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "file_hash": [
        {"tool": "intelowl", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "misp", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "email": [
        {"tool": "osint:email", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "subfinder", "worker_type": "passive_recon_worker", "mode": "passive"},
        {"tool": "intelowl", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
        {"tool": "misp", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "phone": [
        {"tool": "osint:phone", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "misp", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "username": [
        {"tool": "osint:username", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
    "profile_url": [
        {"tool": "osint:social_profile", "worker_type": "internal_osint", "mode": "passive"},
        {"tool": "opencti", "worker_type": "threat_intel_platform", "mode": "passive"},
    ],
}

ALL_KNOWN_TOOLS = frozenset(
    {
        "osint:domain",
        "osint:ip",
        "osint:email",
        "osint:phone",
        "osint:username",
        "osint:social_profile",
        "intelowl",
        "opencti",
        "misp",
        "subfinder",
        "bbot",
        "nuclei",
    }
)


class IntelligenceOrchestrator:
    """Central multi-tool intelligence orchestration engine."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        osint_engine: OSINTOrchestrator,
        *,
        worker_http_client_factory: Optional[Callable[[], httpx.Client]] = None,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.osint_engine = osint_engine
        self.worker_client = IsolatedWorkerClient(
            settings, http_client_factory=worker_http_client_factory
        )
        self.kg = KnowledgeGraphService(db)
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

        # Priority 0 adapters
        self.intelowl = IntelOwlAdapter(settings, self.worker_client)
        self.opencti = OpenCTIAdapter(settings, self.worker_client)
        self.misp = MISPAdapter(settings, self.worker_client)

        # Priority 1 adapters
        self.subfinder = SubfinderWorkerAdapter(settings, self.worker_client, dns_resolver=dns_resolver)
        self.bbot = BBOTWorkerAdapter(settings, self.worker_client, dns_resolver=dns_resolver)
        self.nuclei = NucleiActiveWorkerAdapter(settings, self.worker_client, db, dns_resolver=dns_resolver)

    def list_worker_health(self) -> list[dict[str, Any]]:
        return [
            self.intelowl.health(),
            self.opencti.health(),
            self.misp.health(),
            self.subfinder.health(),
            self.bbot.health(),
            self.nuclei.health(),
        ]

    def build_plan(
        self,
        *,
        target_value: str,
        identifier_type: Optional[str] = None,
        requested_tools: Optional[list[str]] = None,
        execution_mode: str = "passive",
    ) -> dict[str, Any]:
        """Validate target and build a deterministic typed multi-tool execution plan."""
        target_type = detect_identifier_type(target_value, explicit_type=identifier_type)
        default_tasks = list(TYPED_TASK_REGISTRY[target_type])

        if requested_tools:
            cleaned = [t.strip().lower() for t in requested_tools if t.strip()]
            unknown = [t for t in cleaned if t not in ALL_KNOWN_TOOLS]
            if unknown:
                raise ValueError(f"Unknown intelligence tool(s): {unknown}")
            tasks = []
            for t in cleaned:
                if t.startswith("osint:"):
                    wtype = "internal_osint"
                    mode = "passive"
                elif t in ("intelowl", "opencti", "misp"):
                    wtype = "threat_intel_platform"
                    mode = "passive"
                elif t in ("subfinder", "bbot"):
                    wtype = "passive_recon_worker"
                    mode = "passive"
                else:
                    wtype = "active_assessment_worker"
                    mode = "authorised_active"
                tasks.append({"tool": t, "worker_type": wtype, "mode": mode})
        else:
            tasks = default_tasks
            if execution_mode == "authorised_active" and target_type in ("domain", "ip", "url"):
                tasks.append(
                    {"tool": "nuclei", "worker_type": "active_assessment_worker", "mode": "authorised_active"}
                )

        return {
            "target_type": target_type,
            "masked_target": mask_intel_target(target_type, target_value),
            "execution_mode": execution_mode,
            "planned_tasks": tasks,
            "active_assessment_enabled": self.settings.active_assessment_enabled,
        }

    def cancel_job(self, job_id: str) -> bool:
        with self._lock:
            ev = self._cancel_events.get(job_id)
            if ev is not None:
                ev.set()
        with self.db.connection() as conn:
            row = conn.execute("SELECT status FROM intelligence_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if not row:
                return False
            if row["status"] in ("queued", "running"):
                conn.execute(
                    "UPDATE intelligence_jobs SET status = 'cancelled', updated_at = ?, completed_at = ? WHERE job_id = ?",
                    (utc_now_iso(), utc_now_iso(), job_id),
                )
        return True

    def _run_single_tool(
        self,
        *,
        tool_name: str,
        target_type: str,
        target_value: str,
        masked_target: str,
        search_id: str,
        case_id: Optional[str],
        cyber_cell_id: Optional[str],
        officer_id: str,
        execution_mode: str,
        requested_templates: Optional[list[str]],
        cancel_event: threading.Event,
    ) -> AdapterExecutionOutput:
        if cancel_event.is_set():
            return AdapterExecutionOutput(
                tool_name=tool_name,
                worker_type="unknown",
                status="cancelled",
                error_message="Job cancelled.",
            )

        t0 = time.perf_counter()
        try:
            if tool_name.startswith("osint:"):
                mod = tool_name.split(":", 1)[1]
                # If target is a full URL and module is domain, extract hostname for internal domain adapter
                eff_target = target_value
                if mod == "domain" and target_type == "url":
                    eff_target = (urlparse(target_value).hostname or target_value).strip()
                findings = self.osint_engine.execute(modules=[mod], target=eff_target)
                ev_list = [
                    legacy_finding_to_evidence(
                        f,
                        search_id=search_id,
                        case_id=case_id,
                        cyber_cell_id=cyber_cell_id,
                        officer_id=officer_id,
                        target_identifier=masked_target,
                        target_type=target_type,
                    )
                    for f in findings
                ]
                return AdapterExecutionOutput(
                    tool_name=tool_name,
                    worker_type="internal_osint",
                    status="completed",
                    evidence=ev_list,
                    attempts=1,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            if tool_name == "intelowl":
                return self.intelowl.execute(
                    target_type=target_type,
                    target_value=target_value,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    cancel_event=cancel_event,
                )
            if tool_name == "opencti":
                return self.opencti.execute(
                    target_type=target_type,
                    target_value=target_value,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    cancel_event=cancel_event,
                )
            if tool_name == "misp":
                return self.misp.execute(
                    target_type=target_type,
                    target_value=target_value,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    cancel_event=cancel_event,
                )
            if tool_name == "subfinder":
                return self.subfinder.execute(
                    target_type=target_type,
                    target_value=target_value,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    cancel_event=cancel_event,
                )
            if tool_name == "bbot":
                return self.bbot.execute(
                    target_type=target_type,
                    target_value=target_value,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    cancel_event=cancel_event,
                )
            if tool_name == "nuclei":
                return self.nuclei.execute(
                    target_type=target_type,
                    target_value=target_value,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    execution_mode=execution_mode,
                    requested_templates=requested_templates,
                    cancel_event=cancel_event,
                )

            return AdapterExecutionOutput(
                tool_name=tool_name,
                worker_type="unknown",
                status="failed",
                error_message=f"Unsupported tool '{tool_name}'.",
                attempts=1,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except Exception as exc:
            # Strict failure isolation: an unexpected crash in one adapter NEVER kills the job
            return AdapterExecutionOutput(
                tool_name=tool_name,
                worker_type="isolated_failure",
                status="failed",
                error_message=f"Adapter crashed safely ({exc.__class__.__name__}): {exc}",
                attempts=1,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    def execute_investigation(
        self,
        *,
        officer: OfficerProfile,
        target_value: str,
        identifier_type: Optional[str] = None,
        requested_tools: Optional[list[str]] = None,
        execution_mode: str = "passive",
        case_id: Optional[str] = None,
        requested_templates: Optional[list[str]] = None,
        ip_address: str = "unknown",
    ) -> dict[str, Any]:
        """Execute a complete multi-tool intelligence investigation synchronously with full
        job/task persistence, failure isolation, correlation, KG persistence, and reporting."""
        clean_target = (target_value or "").strip()
        plan = self.build_plan(
            target_value=clean_target,
            identifier_type=identifier_type,
            requested_tools=requested_tools,
            execution_mode=execution_mode,
        )
        target_type = plan["target_type"]
        masked_target = plan["masked_target"]
        target_sha256 = hashlib.sha256(clean_target.lower().encode("utf-8")).hexdigest()

        job_id = f"JOB-{uuid.uuid4().hex[:12].upper()}"
        now = utc_now_iso()
        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[job_id] = cancel_event

        # 1. Allocate sequential CIA-OSINT-YYYY-NNNNNN Search ID & persist initial job + tasks
        with self.db.connection() as conn:
            search_id = self.db.generate_next_search_id(conn)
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
                    case_id,
                    f"intel:{target_type}",
                    masked_target,
                    target_sha256,
                    "partial",
                    "[]",
                    "[]",
                    0,
                    "[]",
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO intelligence_jobs (
                    job_id, search_id, officer_user_id, officer_id, cyber_cell_id, case_id,
                    identifier_type, masked_target, target_sha256, execution_mode, status,
                    execution_plan_json, modules_requested_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    search_id,
                    officer.id,
                    officer.officer_id or "",
                    officer.cyber_cell_id,
                    case_id,
                    target_type,
                    masked_target,
                    target_sha256,
                    execution_mode,
                    "running",
                    json.dumps(plan),
                    json.dumps([t["tool"] for t in plan["planned_tasks"]]),
                    now,
                    now,
                ),
            )
            task_ids: dict[str, str] = {}
            for t in plan["planned_tasks"]:
                tid = f"TSK-{uuid.uuid4().hex[:10].upper()}"
                task_ids[t["tool"]] = tid
                conn.execute(
                    """
                    INSERT INTO intelligence_job_tasks (
                        task_id, job_id, tool_name, worker_type, status
                    ) VALUES (?, ?, ?, ?, 'queued')
                    """,
                    (tid, job_id, t["tool"], t["worker_type"]),
                )

        # 2. Execute each planned task with strict failure isolation
        all_evidence: list[NormalizedEvidenceRecord] = []
        task_summaries: list[dict[str, Any]] = []
        modules_completed: list[str] = []
        modules_failed: list[str] = []

        try:
            for t in plan["planned_tasks"]:
                tool_name = t["tool"]
                tid = task_ids[tool_name]
                started_at = utc_now_iso()
                with self.db.connection() as conn:
                    conn.execute(
                        "UPDATE intelligence_job_tasks SET status = 'running', started_at = ? WHERE task_id = ?",
                        (started_at, tid),
                    )

                out = self._run_single_tool(
                    tool_name=tool_name,
                    target_type=target_type,
                    target_value=clean_target,
                    masked_target=masked_target,
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=officer.cyber_cell_id,
                    officer_id=officer.officer_id or "",
                    execution_mode=execution_mode,
                    requested_templates=requested_templates,
                    cancel_event=cancel_event,
                )

                completed_at = utc_now_iso()
                with self.db.connection() as conn:
                    conn.execute(
                        """
                        UPDATE intelligence_job_tasks
                        SET status = ?, attempts = ?, duration_ms = ?, findings_count = ?,
                            error_message = ?, completed_at = ?
                        WHERE task_id = ?
                        """,
                        (
                            out.status,
                            out.attempts,
                            out.duration_ms,
                            len(out.evidence),
                            out.error_message,
                            completed_at,
                            tid,
                        ),
                    )

                if out.status == "completed":
                    modules_completed.append(tool_name)
                elif out.status in ("failed", "rate_limited", "blocked_policy", "cancelled"):
                    modules_failed.append(tool_name)

                all_evidence.extend(out.evidence)
                task_summaries.append(
                    {
                        "task_id": tid,
                        "tool_name": tool_name,
                        "worker_type": out.worker_type,
                        "status": out.status,
                        "attempts": out.attempts,
                        "duration_ms": out.duration_ms,
                        "findings_count": len(out.evidence),
                        "error_message": out.error_message,
                    }
                )

            # 3. Correlate evidence across sources
            correlation = correlate_evidence(
                target_type=target_type,
                target_value=clean_target,
                evidence_items=all_evidence,
            )

            # 4. Persist normalized evidence & cell-isolated knowledge graph
            done_at = utc_now_iso()
            if cancel_event.is_set():
                final_job_status = "cancelled"
                osint_status = "partial"
            elif modules_completed and not modules_failed:
                final_job_status = "completed"
                osint_status = "completed"
            elif modules_completed and modules_failed:
                final_job_status = "partial"
                osint_status = "partial"
            elif not modules_completed and all(t["status"] == "not_configured" for t in task_summaries):
                final_job_status = "partial"
                osint_status = "partial"
            else:
                final_job_status = "failed"
                osint_status = "failed"

            with self.db.connection() as conn:
                for ev in correlation.deduplicated_evidence:
                    conn.execute(
                        """
                        INSERT INTO normalized_evidence (
                            evidence_id, job_id, search_id, case_id, cyber_cell_id, officer_id,
                            source_tool, source_type, source_url, target_identifier, target_type,
                            observed_entity_type, observed_entity_value, finding_summary,
                            raw_reference_hash, collected_at, event_timestamp, confidence_score,
                            verification_status, classification, false_positive_risk,
                            contradiction_flags_json, metadata_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ev.evidence_id,
                            job_id,
                            search_id,
                            case_id,
                            officer.cyber_cell_id,
                            officer.officer_id or "",
                            ev.source_tool,
                            ev.source_type,
                            ev.source_url,
                            ev.target_identifier,
                            ev.target_type,
                            ev.observed_entity_type,
                            ev.observed_entity_value,
                            ev.finding_summary,
                            ev.raw_reference_hash,
                            ev.collected_at,
                            ev.event_timestamp,
                            ev.confidence_score,
                            ev.verification_status,
                            ev.classification,
                            ev.false_positive_risk,
                            json.dumps(ev.contradiction_flags),
                            json.dumps(ev.metadata),
                            done_at,
                        ),
                    )

                graph_summary = self.kg.persist_correlated_graph(
                    conn,
                    cyber_cell_id=officer.cyber_cell_id,
                    case_id=case_id,
                    target_type=target_type,
                    target_value=clean_target,
                    masked_target=masked_target,
                    evidence_items=correlation.deduplicated_evidence,
                    relationships=correlation.relationships,
                )

                # 5. Generate strictly evidence-grounded investigative report
                report = generate_investigative_report(
                    job_id=job_id,
                    search_id=search_id,
                    officer_id=officer.officer_id or "",
                    cyber_cell_id=officer.cyber_cell_id,
                    case_id=case_id,
                    target_type=target_type,
                    masked_target=masked_target,
                    execution_mode=execution_mode,
                    task_summaries=task_summaries,
                    correlation=correlation,
                    graph_summary=graph_summary,
                )

                sources_consulted = sorted({ev.source_tool for ev in correlation.deduplicated_evidence})
                ev_refs = [
                    {
                        "evidence_id": ev.evidence_id,
                        "source_tool": ev.source_tool,
                        "source_url": ev.source_url,
                        "raw_reference_hash": ev.raw_reference_hash,
                        "classification": ev.classification,
                    }
                    for ev in correlation.deduplicated_evidence
                ]

                conn.execute(
                    """
                    UPDATE osint_searches
                    SET status = ?, sources_json = ?, evidence_refs_json = ?,
                        findings_count = ?, findings_json = ?
                    WHERE search_id = ?
                    """,
                    (
                        osint_status,
                        json.dumps(sources_consulted),
                        json.dumps(ev_refs),
                        len(correlation.deduplicated_evidence),
                        json.dumps([ev.to_dict() for ev in correlation.deduplicated_evidence]),
                        search_id,
                    ),
                )

                conn.execute(
                    """
                    UPDATE intelligence_jobs
                    SET status = ?, modules_completed_json = ?, modules_failed_json = ?,
                        evidence_count = ?, relationships_count = ?, contradictions_count = ?,
                        report_json = ?, updated_at = ?, completed_at = ?
                    WHERE job_id = ?
                    """,
                    (
                        final_job_status,
                        json.dumps(modules_completed),
                        json.dumps(modules_failed),
                        len(correlation.deduplicated_evidence),
                        graph_summary["relationships_count"],
                        len(correlation.contradictions),
                        json.dumps(report),
                        done_at,
                        done_at,
                        job_id,
                    ),
                )

                record_audit_event(
                    conn,
                    action="intel.orchestrated_investigation_completed",
                    actor_user_id=officer.id,
                    actor_officer_id=officer.officer_id,
                    actor_role=officer.role.value,
                    severity="warning" if any(t["status"] == "blocked_policy" for t in task_summaries) else "info",
                    target_type="intelligence_job",
                    target_id=job_id,
                    ip_address=ip_address,
                    details={
                        "job_id": job_id,
                        "search_id": search_id,
                        "cyber_cell_id": officer.cyber_cell_id,
                        "target_type": target_type,
                        "masked_target": masked_target,
                        "execution_mode": execution_mode,
                        "status": final_job_status,
                        "evidence_count": len(correlation.deduplicated_evidence),
                        "contradictions_count": len(correlation.contradictions),
                        "modules_completed": modules_completed,
                        "modules_failed": modules_failed,
                    },
                )
        finally:
            with self._lock:
                self._cancel_events.pop(job_id, None)

        return {
            "job_id": job_id,
            "search_id": search_id,
            "officer_id": officer.officer_id,
            "cyber_cell_id": officer.cyber_cell_id,
            "case_id": case_id,
            "target_type": target_type,
            "masked_target": masked_target,
            "execution_mode": execution_mode,
            "status": final_job_status,
            "execution_plan": plan,
            "tasks": task_summaries,
            "evidence_count": len(correlation.deduplicated_evidence),
            "duplicates_suppressed": correlation.duplicate_count,
            "evidence": [ev.to_dict() for ev in correlation.deduplicated_evidence],
            "corroborated_entities": correlation.corroborated_entities,
            "contradictions": correlation.contradictions,
            "knowledge_graph": graph_summary,
            "report": report,
            "created_at": now,
            "completed_at": done_at,
        }
