"""Automated Evidence-Backed Investigative Reasoning & Report Generator.

Guarantees:
  - Zero paid AI-provider dependencies (fully deterministic, reproducible, auditable).
  - Strictly separates:
      1. verified_facts
      2. corroborated_indicators
      3. unverified_indicators
      4. analytical_hypotheses
      5. false_positives
      6. contradictory_evidence
  - Every analytical statement explicitly cites actual `evidence_id` records from
    the current run — never fabricates citations, entities, or uncollected data.
  - Produces a tamper-evident `integrity_sha256` over the structured report.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from app.database import utc_now_iso
from app.intel.correlation import CorrelationResult
from app.intel.schema import NormalizedEvidenceRecord


def generate_investigative_report(
    *,
    job_id: str,
    search_id: str,
    officer_id: str,
    cyber_cell_id: Optional[str],
    case_id: Optional[str],
    target_type: str,
    masked_target: str,
    execution_mode: str,
    task_summaries: list[dict[str, Any]],
    correlation: CorrelationResult,
    graph_summary: dict[str, Any],
) -> dict[str, Any]:
    """Generate a defensible, strictly evidence-grounded investigative intelligence report."""
    buckets: dict[str, list[dict[str, Any]]] = {
        "verified_facts": [],
        "corroborated_indicators": [],
        "unverified_indicators": [],
        "analytical_hypotheses": [],
        "false_positives": [],
        "contradictory_evidence": [],
    }
    bucket_map = {
        "verified_fact": "verified_facts",
        "corroborated_indicator": "corroborated_indicators",
        "unverified_indicator": "unverified_indicators",
        "analytical_hypothesis": "analytical_hypotheses",
        "false_positive": "false_positives",
        "contradictory_evidence": "contradictory_evidence",
    }

    timeline: list[dict[str, Any]] = []
    for ev in correlation.deduplicated_evidence:
        entry = {
            "evidence_id": ev.evidence_id,
            "source_tool": ev.source_tool,
            "source_url": ev.source_url,
            "observed_entity": f"{ev.observed_entity_type}:{ev.observed_entity_value}",
            "summary": ev.finding_summary,
            "confidence_score": ev.confidence_score,
            "verification_status": ev.verification_status,
            "false_positive_risk": ev.false_positive_risk,
            "contradiction_flags": ev.contradiction_flags,
            "raw_reference_hash": ev.raw_reference_hash,
        }
        target_bucket = bucket_map.get(ev.classification, "unverified_indicators")
        buckets[target_bucket].append(entry)

        timeline.append(
            {
                "timestamp": ev.event_timestamp or ev.collected_at,
                "timestamp_source": "event_timestamp" if ev.event_timestamp else "collected_at",
                "evidence_id": ev.evidence_id,
                "source_tool": ev.source_tool,
                "summary": ev.finding_summary,
                "classification": ev.classification,
            }
        )

    timeline.sort(key=lambda item: str(item["timestamp"]))

    completed_tools = [t["tool_name"] for t in task_summaries if t["status"] == "completed"]
    not_configured_tools = [t["tool_name"] for t in task_summaries if t["status"] == "not_configured"]
    failed_tools = [t["tool_name"] for t in task_summaries if t["status"] in ("failed", "rate_limited")]
    blocked_tools = [t["tool_name"] for t in task_summaries if t["status"] == "blocked_policy"]

    # Build strictly grounded executive summary
    summary_parts = [
        f"Orchestration job {job_id} (Search ID {search_id}) investigated {target_type} target '{masked_target}' "
        f"in '{execution_mode}' mode across {len(task_summaries)} planned modules "
        f"({len(completed_tools)} completed, {len(not_configured_tools)} not configured, "
        f"{len(failed_tools)} failed/rate-limited, {len(blocked_tools)} policy-blocked).",
        f"Collected {len(correlation.deduplicated_evidence)} unique normalized evidence records "
        f"({correlation.duplicate_count} duplicates suppressed): "
        f"{len(buckets['verified_facts'])} verified facts, "
        f"{len(buckets['corroborated_indicators'])} corroborated indicators, "
        f"{len(buckets['unverified_indicators'])} unverified indicators, "
        f"{len(buckets['analytical_hypotheses'])} analytical hypotheses, "
        f"{len(buckets['contradictory_evidence'])} contradictory records.",
    ]
    if correlation.contradictions:
        summary_parts.append(
            f"ATTENTION: {len(correlation.contradictions)} cross-source contradiction(s) detected and "
            "flagged for manual officer adjudication before relying on affected indicators."
        )
    if graph_summary.get("relationships_count", 0) > 0:
        summary_parts.append(
            f"Persisted {graph_summary['entities_count']} entities and "
            f"{graph_summary['relationships_count']} evidence-backed relationships in the "
            "Cyber Cell-isolated Knowledge Graph."
        )

    # Actionable, lawful next steps derived strictly from actual gaps/findings
    next_steps: list[str] = []
    if correlation.contradictions:
        next_steps.append(
            "Manually review contradictory evidence entries and obtain primary registrar/ISP/court-authorised records."
        )
    if buckets["analytical_hypotheses"]:
        next_steps.append(
            "Verify analytical hypotheses (including any username/profile overlaps) through independent lawful attribution; "
            "do not treat handle overlap alone as proof of human identity."
        )
    if not_configured_tools:
        next_steps.append(
            f"Optional external intelligence engines currently not configured: {', '.join(not_configured_tools)}. "
            "Configure server-side credentials/workers to expand cross-source coverage."
        )
    if failed_tools:
        next_steps.append(
            f"Re-run failed or rate-limited modules ({', '.join(failed_tools)}) once upstream availability recovers."
        )
    if not next_steps:
        next_steps.append(
            "Archive report hash in case file and corroborate high-confidence indicators via formal lawful process."
        )

    report_body: dict[str, Any] = {
        "report_version": "1.0",
        "generated_at": utc_now_iso(),
        "attribution": {
            "job_id": job_id,
            "search_id": search_id,
            "officer_id": officer_id,
            "cyber_cell_id": cyber_cell_id,
            "case_id": case_id,
            "target_type": target_type,
            "masked_target": masked_target,
            "execution_mode": execution_mode,
        },
        "executive_summary": " ".join(summary_parts),
        "evidence_classification_breakdown": buckets,
        "counts": {
            "total_unique_evidence": len(correlation.deduplicated_evidence),
            "duplicates_suppressed": correlation.duplicate_count,
            "verified_facts": len(buckets["verified_facts"]),
            "corroborated_indicators": len(buckets["corroborated_indicators"]),
            "unverified_indicators": len(buckets["unverified_indicators"]),
            "analytical_hypotheses": len(buckets["analytical_hypotheses"]),
            "false_positives": len(buckets["false_positives"]),
            "contradictory_evidence": len(buckets["contradictory_evidence"]),
            "relationships": graph_summary.get("relationships_count", 0),
        },
        "contradictions_analysis": correlation.contradictions,
        "corroborated_entities": correlation.corroborated_entities,
        "timeline": timeline,
        "module_execution_summary": task_summaries,
        "gaps_and_next_steps": next_steps,
        "evidentiary_guardrails": [
            "All statements are strictly grounded in recorded evidence_id artifacts from this investigation.",
            "Unverified indicators and analytical hypotheses are explicitly separated from verified facts.",
            "Human identity is never automatically confirmed from username, profile, email, or image overlap.",
        ],
    }

    canonical = json.dumps(report_body, sort_keys=True, ensure_ascii=True)
    report_body["integrity_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return report_body
