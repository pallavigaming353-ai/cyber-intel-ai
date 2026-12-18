"""Priority 0 Threat Intelligence Platform Adapters:
  - IntelOwl (v6.8.0, AGPL-3.0) — REST API observable & file-hash analysis
  - OpenCTI (v7.261215.0, Apache-2.0) — STIX 2.1 GraphQL observable & indicator search
  - MISP (v3.0 / v2.5.55, AGPL-3.0) — REST API IOC attribute & event correlation

All adapters:
  - Return honest `not_configured` when server-side URL/API key are absent.
  - Normalize upstream responses into the 21-field Common Evidence Schema.
  - Never fabricate results or swallow upstream failures silently.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from app.config import Settings
from app.database import utc_now_iso
from app.intel.schema import (
    NormalizedEvidenceRecord,
    compute_raw_reference_hash,
    detect_hash_algorithm,
)
from app.intel.workers import IsolatedWorkerClient


@dataclass
class AdapterExecutionOutput:
    tool_name: str
    worker_type: str
    status: str  # completed | partial | failed | not_configured | rate_limited | cancelled | blocked_policy
    evidence: list[NormalizedEvidenceRecord] = field(default_factory=list)
    error_message: Optional[str] = None
    attempts: int = 0
    duration_ms: float = 0.0


class IntelOwlAdapter:
    """IntelOwl REST API adapter (/api/analyze_observable + /api/jobs/{id})."""

    tool_name = "intelowl"
    worker_type = "threat_intel_platform"
    supported_types = frozenset({"domain", "ip", "url", "file_hash", "email"})

    def __init__(self, settings: Settings, worker_client: IsolatedWorkerClient) -> None:
        self.settings = settings
        self.client = worker_client

    def is_configured(self) -> bool:
        return bool(self.settings.intelowl_url and self.settings.intelowl_api_key)

    def health(self) -> dict[str, Any]:
        if not self.is_configured():
            return {
                "service": self.tool_name,
                "status": "not_configured",
                "checked_at": utc_now_iso(),
                "detail": "INTELOWL_URL / INTELOWL_API_KEY not configured server-side.",
            }
        return self.client.check_health(
            self.tool_name,
            f"{self.settings.intelowl_url}/api/healthcheck",
            headers={"Authorization": f"Token {self.settings.intelowl_api_key}"},
        )

    def execute(
        self,
        *,
        target_type: str,
        target_value: str,
        masked_target: str,
        search_id: str,
        case_id: Optional[str],
        cyber_cell_id: Optional[str],
        officer_id: str,
        cancel_event: Optional[threading.Event] = None,
    ) -> AdapterExecutionOutput:
        if not self.is_configured():
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="not_configured",
                error_message="IntelOwl is not configured server-side (INTELOWL_URL / INTELOWL_API_KEY missing).",
            )

        classification_map = {
            "ip": "ip",
            "domain": "domain",
            "url": "url",
            "file_hash": "hash",
            "email": "generic",
        }
        obs_class = classification_map.get(target_type, "generic")
        headers = {"Authorization": f"Token {self.settings.intelowl_api_key}"}

        submit_res = self.client.call_json(
            method="POST",
            url=f"{self.settings.intelowl_url}/api/analyze_observable",
            json_body={
                "observable_name": target_value,
                "observable_classification": obs_class,
                "tlp": "AMBER",
            },
            headers=headers,
            cancel_event=cancel_event,
        )
        if not submit_res.ok:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status=submit_res.status,
                error_message=submit_res.error,
                attempts=submit_res.attempts,
                duration_ms=submit_res.duration_ms,
            )

        payload = submit_res.payload or {}
        if not isinstance(payload, dict):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="IntelOwl returned unexpected non-object response.",
                attempts=submit_res.attempts,
                duration_ms=submit_res.duration_ms,
            )

        job_id = payload.get("job_id")
        analyzer_reports = payload.get("analyzer_reports")
        total_ms = submit_res.duration_ms
        total_attempts = submit_res.attempts

        # If IntelOwl returned an async job_id without inline reports, fetch job result
        if analyzer_reports is None and job_id is not None:
            job_res = self.client.call_json(
                method="GET",
                url=f"{self.settings.intelowl_url}/api/jobs/{job_id}",
                headers=headers,
                cancel_event=cancel_event,
            )
            total_ms += job_res.duration_ms
            total_attempts += job_res.attempts
            if not job_res.ok or not isinstance(job_res.payload, dict):
                return AdapterExecutionOutput(
                    tool_name=self.tool_name,
                    worker_type=self.worker_type,
                    status=job_res.status if not job_res.ok else "failed",
                    error_message=job_res.error or "Invalid IntelOwl job payload.",
                    attempts=total_attempts,
                    duration_ms=round(total_ms, 2),
                )
            analyzer_reports = job_res.payload.get("analyzer_reports", [])

        if not isinstance(analyzer_reports, list):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="IntelOwl job response missing valid analyzer_reports list.",
                attempts=total_attempts,
                duration_ms=round(total_ms, 2),
            )

        evidence_list: list[NormalizedEvidenceRecord] = []
        source_url = (
            f"{self.settings.intelowl_url}/api/jobs/{job_id}"
            if job_id is not None
            else f"{self.settings.intelowl_url}/api/analyze_observable"
        )

        for rep in analyzer_reports:
            if not isinstance(rep, dict):
                continue
            analyzer_name = str(rep.get("name") or "unknown_analyzer")
            rep_status = str(rep.get("status") or "UNKNOWN")
            report_data = rep.get("report") if isinstance(rep.get("report"), dict) else {}
            malicious = bool(report_data.get("malicious") or report_data.get("found_threat"))
            verdict = str(report_data.get("verdict") or ("malicious" if malicious else "observed"))
            score = float(report_data.get("confidence", 0.78 if malicious else 0.45))

            summary = (
                f"IntelOwl analyzer '{analyzer_name}' ({rep_status}): verdict={verdict} "
                f"for {target_type} {masked_target}."
            )
            if report_data.get("summary"):
                summary = f"IntelOwl/{analyzer_name}: {report_data['summary']}"

            evidence_list.append(
                NormalizedEvidenceRecord(
                    evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    source_tool=f"intelowl:{analyzer_name}",
                    source_type=self.worker_type,
                    source_url=source_url,
                    target_identifier=masked_target,
                    target_type=target_type,
                    observed_entity_type=str(report_data.get("entity_type") or target_type),
                    observed_entity_value=str(report_data.get("entity_value") or target_value),
                    finding_summary=summary,
                    raw_reference_hash=compute_raw_reference_hash(rep),
                    collected_at=utc_now_iso(),
                    event_timestamp=rep.get("end_time") or report_data.get("timestamp"),
                    confidence_score=score,
                    verification_status="corroborated" if malicious else "unverified",
                    classification="corroborated_indicator" if malicious else "unverified_indicator",
                    false_positive_risk="low" if malicious and score >= 0.75 else "medium",
                    contradiction_flags=[],
                    metadata={
                        "intelowl_job_id": job_id,
                        "analyzer": analyzer_name,
                        "analyzer_status": rep_status,
                        "verdict": verdict,
                        "malicious": malicious,
                        "raw_report": report_data,
                    },
                )
            )

        return AdapterExecutionOutput(
            tool_name=self.tool_name,
            worker_type=self.worker_type,
            status="completed",
            evidence=evidence_list,
            attempts=total_attempts,
            duration_ms=round(total_ms, 2),
        )


class OpenCTIAdapter:
    """OpenCTI STIX 2.1 GraphQL adapter (/graphql)."""

    tool_name = "opencti"
    worker_type = "threat_intel_platform"
    supported_types = frozenset({"domain", "ip", "url", "file_hash", "email", "username"})

    _SEARCH_QUERY = """
    query SearchCyberObservables($search: String!) {
      stixCyberObservables(search: $search, first: 15) {
        edges {
          node {
            id
            standard_id
            entity_type
            observable_value
            x_opencti_score
            created_at
            updated_at
            objectLabel { value }
            indicators {
              edges {
                node {
                  id
                  name
                  pattern
                  confidence
                  valid_from
                }
              }
            }
          }
        }
      }
    }
    """

    def __init__(self, settings: Settings, worker_client: IsolatedWorkerClient) -> None:
        self.settings = settings
        self.client = worker_client

    def is_configured(self) -> bool:
        return bool(self.settings.opencti_url and self.settings.opencti_api_key)

    def health(self) -> dict[str, Any]:
        if not self.is_configured():
            return {
                "service": self.tool_name,
                "status": "not_configured",
                "checked_at": utc_now_iso(),
                "detail": "OPENCTI_URL / OPENCTI_API_KEY not configured server-side.",
            }
        res = self.client.call_json(
            method="POST",
            url=f"{self.settings.opencti_url}/graphql",
            json_body={"query": "{ about { version } }"},
            headers={"Authorization": f"Bearer {self.settings.opencti_api_key}"},
            timeout=5.0,
            max_retries=0,
        )
        return {
            "service": self.tool_name,
            "status": "healthy" if res.ok and not (res.payload or {}).get("errors") else "unhealthy",
            "http_status": res.http_status,
            "latency_ms": res.duration_ms,
            "checked_at": utc_now_iso(),
            "detail": "OK" if res.ok else (res.error or "GraphQL healthcheck failed"),
        }

    def execute(
        self,
        *,
        target_type: str,
        target_value: str,
        masked_target: str,
        search_id: str,
        case_id: Optional[str],
        cyber_cell_id: Optional[str],
        officer_id: str,
        cancel_event: Optional[threading.Event] = None,
    ) -> AdapterExecutionOutput:
        if not self.is_configured():
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="not_configured",
                error_message="OpenCTI is not configured server-side (OPENCTI_URL / OPENCTI_API_KEY missing).",
            )

        res = self.client.call_json(
            method="POST",
            url=f"{self.settings.opencti_url}/graphql",
            json_body={
                "query": self._SEARCH_QUERY,
                "variables": {"search": target_value},
            },
            headers={"Authorization": f"Bearer {self.settings.opencti_api_key}"},
            cancel_event=cancel_event,
        )
        if not res.ok:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status=res.status,
                error_message=res.error,
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        payload = res.payload
        if not isinstance(payload, dict) or payload.get("errors"):
            err_msg = (
                str(payload.get("errors"))
                if isinstance(payload, dict) and payload.get("errors")
                else "OpenCTI returned invalid GraphQL response."
            )
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message=err_msg,
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        edges = (
            payload.get("data", {})
            .get("stixCyberObservables", {})
            .get("edges", [])
        )
        if not isinstance(edges, list):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="OpenCTI response missing stixCyberObservables.edges list.",
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        evidence_list: list[NormalizedEvidenceRecord] = []
        for edge in edges:
            node = (edge or {}).get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict):
                continue
            stix_id = str(node.get("standard_id") or node.get("id") or "")
            obs_val = str(node.get("observable_value") or target_value)
            obs_type = str(node.get("entity_type") or target_type).lower().replace("-", "_")
            raw_score = node.get("x_opencti_score")
            conf = min(1.0, max(0.1, float(raw_score) / 100.0)) if raw_score is not None else 0.55
            labels = [
                str(lb.get("value"))
                for lb in (node.get("objectLabel") or [])
                if isinstance(lb, dict) and lb.get("value")
            ]
            ind_edges = ((node.get("indicators") or {}).get("edges")) or []
            ind_names = [
                str((ie.get("node") or {}).get("name"))
                for ie in ind_edges
                if isinstance(ie, dict) and (ie.get("node") or {}).get("name")
            ]

            verdict_malicious = conf >= 0.70 or any(
                k in " ".join(labels).lower() for k in ("malicious", "phishing", "c2", "ransomware", "malware")
            )
            summary = (
                f"OpenCTI STIX observable ({obs_type}) matched '{obs_val}' "
                f"(score={raw_score}, labels={labels or ['none']}, indicators={len(ind_names)})."
            )
            evidence_list.append(
                NormalizedEvidenceRecord(
                    evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    source_tool="opencti:stix2",
                    source_type=self.worker_type,
                    source_url=f"{self.settings.opencti_url}/dashboard/observations/observables/{node.get('id', '')}",
                    target_identifier=masked_target,
                    target_type=target_type,
                    observed_entity_type=obs_type,
                    observed_entity_value=obs_val,
                    finding_summary=summary,
                    raw_reference_hash=compute_raw_reference_hash(node),
                    collected_at=utc_now_iso(),
                    event_timestamp=node.get("updated_at") or node.get("created_at"),
                    confidence_score=conf,
                    verification_status="corroborated" if verdict_malicious else "unverified",
                    classification="corroborated_indicator" if verdict_malicious else "unverified_indicator",
                    false_positive_risk="low" if conf >= 0.75 else "medium",
                    contradiction_flags=[],
                    metadata={
                        "opencti_stix_id": stix_id,
                        "opencti_score": raw_score,
                        "labels": labels,
                        "indicators": ind_names,
                        "malicious": verdict_malicious,
                    },
                )
            )

        return AdapterExecutionOutput(
            tool_name=self.tool_name,
            worker_type=self.worker_type,
            status="completed",
            evidence=evidence_list,
            attempts=res.attempts,
            duration_ms=res.duration_ms,
        )


class MISPAdapter:
    """MISP REST API adapter (/attributes/restSearch)."""

    tool_name = "misp"
    worker_type = "threat_intel_platform"
    supported_types = frozenset({"domain", "ip", "url", "file_hash", "email", "phone"})

    def __init__(self, settings: Settings, worker_client: IsolatedWorkerClient) -> None:
        self.settings = settings
        self.client = worker_client

    def is_configured(self) -> bool:
        return bool(self.settings.misp_url and self.settings.misp_api_key)

    def health(self) -> dict[str, Any]:
        if not self.is_configured():
            return {
                "service": self.tool_name,
                "status": "not_configured",
                "checked_at": utc_now_iso(),
                "detail": "MISP_URL / MISP_API_KEY not configured server-side.",
            }
        return self.client.check_health(
            self.tool_name,
            f"{self.settings.misp_url}/servers/getVersion",
            headers={"Authorization": self.settings.misp_api_key},
        )

    def execute(
        self,
        *,
        target_type: str,
        target_value: str,
        masked_target: str,
        search_id: str,
        case_id: Optional[str],
        cyber_cell_id: Optional[str],
        officer_id: str,
        cancel_event: Optional[threading.Event] = None,
    ) -> AdapterExecutionOutput:
        if not self.is_configured():
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="not_configured",
                error_message="MISP is not configured server-side (MISP_URL / MISP_API_KEY missing).",
            )

        search_body: dict[str, Any] = {
            "returnFormat": "json",
            "value": target_value,
            "limit": 25,
            "includeEventTags": True,
        }
        if target_type == "file_hash":
            algo = detect_hash_algorithm(target_value)
            if algo:
                search_body["type"] = algo

        res = self.client.call_json(
            method="POST",
            url=f"{self.settings.misp_url}/attributes/restSearch",
            json_body=search_body,
            headers={
                "Authorization": self.settings.misp_api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            cancel_event=cancel_event,
        )
        if not res.ok:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status=res.status,
                error_message=res.error,
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        payload = res.payload
        if not isinstance(payload, dict) or not isinstance(payload.get("response"), dict):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="MISP returned malformed response payload.",
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        attrs = payload["response"].get("Attribute", [])
        if not isinstance(attrs, list):
            attrs = []

        evidence_list: list[NormalizedEvidenceRecord] = []
        for attr in attrs:
            if not isinstance(attr, dict):
                continue
            event_id = str(attr.get("event_id") or "")
            attr_type = str(attr.get("type") or target_type)
            attr_val = str(attr.get("value") or target_value)
            to_ids = bool(attr.get("to_ids"))
            event_info = str((attr.get("Event") or {}).get("info") or attr.get("comment") or "")
            tags = [
                str(t.get("name"))
                for t in (attr.get("Tag") or [])
                if isinstance(t, dict) and t.get("name")
            ]

            conf = 0.80 if to_ids else 0.55
            summary = (
                f"MISP Event #{event_id or 'N/A'} ({attr_type}): '{attr_val}' "
                f"to_ids={to_ids}" + (f" — {event_info}" if event_info else "")
            )
            evidence_list.append(
                NormalizedEvidenceRecord(
                    evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    source_tool="misp:attributes",
                    source_type=self.worker_type,
                    source_url=f"{self.settings.misp_url}/events/view/{event_id}" if event_id else f"{self.settings.misp_url}/attributes/restSearch",
                    target_identifier=masked_target,
                    target_type=target_type,
                    observed_entity_type=target_type if target_type == "file_hash" else attr_type,
                    observed_entity_value=attr_val,
                    finding_summary=summary,
                    raw_reference_hash=compute_raw_reference_hash(attr),
                    collected_at=utc_now_iso(),
                    event_timestamp=str(attr.get("timestamp")) if attr.get("timestamp") else None,
                    confidence_score=conf,
                    verification_status="corroborated" if to_ids else "unverified",
                    classification="corroborated_indicator" if to_ids else "unverified_indicator",
                    false_positive_risk="low" if to_ids else "medium",
                    contradiction_flags=[],
                    metadata={
                        "misp_event_id": event_id,
                        "misp_category": attr.get("category"),
                        "to_ids": to_ids,
                        "tags": tags,
                        "event_info": event_info,
                        "malicious": to_ids,
                    },
                )
            )

        return AdapterExecutionOutput(
            tool_name=self.tool_name,
            worker_type=self.worker_type,
            status="completed",
            evidence=evidence_list,
            attempts=res.attempts,
            duration_ms=res.duration_ms,
        )
