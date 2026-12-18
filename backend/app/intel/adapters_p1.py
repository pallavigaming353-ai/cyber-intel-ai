"""Priority 1 Reconnaissance & Controlled Active-Assessment Worker Adapters:
  - Subfinder (v2.17.0, MIT) — Passive subdomain enumeration via isolated worker
  - BBOT (v3.0.2, GPL-3.0) — Scoped passive external reconnaissance via isolated worker
  - Nuclei (v3.11.1, MIT) — Strictly authorised active assessment via isolated worker

Security controls enforced here:
  - Every target is checked via `validate_external_target_not_private()` BEFORE any
    worker call, blocking loopback, RFC1918 private, link-local, metadata, and DNS
    rebinding destinations.
  - Nuclei is DISABLED BY DEFAULT and requires:
      1. `settings.active_assessment_enabled == True`
      2. `execution_mode == "authorised_active"`
      3. An active, non-expired `active_scan_authorisations` database record for the
         target host belonging to the officer's Cyber Cell (or HQ)
      4. Strict template allowlist matching `settings.active_scan_approved_templates`
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from app.config import Settings
from app.database import Database, utc_now_iso
from app.intel.adapters_p0 import AdapterExecutionOutput
from app.intel.schema import (
    NormalizedEvidenceRecord,
    compute_raw_reference_hash,
    extract_host_from_target,
)
from app.intel.workers import IsolatedWorkerClient, validate_external_target_not_private
from app.osint.base import SSRFBlockedError


class SubfinderWorkerAdapter:
    """Isolated Subfinder passive subdomain enumeration worker adapter."""

    tool_name = "subfinder"
    worker_type = "passive_recon_worker"
    supported_types = frozenset({"domain", "url", "email"})

    def __init__(
        self,
        settings: Settings,
        worker_client: IsolatedWorkerClient,
        *,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
    ) -> None:
        self.settings = settings
        self.client = worker_client
        self._dns_resolver = dns_resolver

    def is_configured(self) -> bool:
        return bool(self.settings.subfinder_worker_url)

    def health(self) -> dict[str, Any]:
        return self.client.check_health(
            self.tool_name,
            f"{self.settings.subfinder_worker_url}/health" if self.settings.subfinder_worker_url else "",
            sign_as_worker=True,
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
                error_message="Subfinder isolated worker is not configured (SUBFINDER_WORKER_URL missing).",
            )

        host = extract_host_from_target(target_type, target_value)
        if not host:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message=f"Cannot extract domain from {target_type} target.",
            )

        try:
            safe_host = validate_external_target_not_private(
                "domain", host, dns_resolver=self._dns_resolver
            )
        except SSRFBlockedError as exc:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message=f"SSRF/private target blocked before Subfinder dispatch: {exc}",
            )

        res = self.client.call_json(
            method="POST",
            url=f"{self.settings.subfinder_worker_url}/v1/subfinder/enumerate",
            json_body={
                "domain": safe_host,
                "passive_only": True,
                "search_id": search_id,
                "timeout_seconds": int(min(self.settings.worker_timeout_seconds, 60)),
            },
            sign_as_worker=True,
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
        if not isinstance(payload, dict) or not isinstance(payload.get("subdomains"), list):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="Subfinder worker returned invalid payload (expected 'subdomains' list).",
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        evidence_list: list[NormalizedEvidenceRecord] = []
        for item in payload["subdomains"][:100]:
            if isinstance(item, str):
                sub = item.strip().lower()
                sources = ["subfinder_passive"]
            elif isinstance(item, dict):
                sub = str(item.get("host") or item.get("subdomain") or "").strip().lower()
                sources = list(item.get("sources") or [item.get("source") or "subfinder_passive"])
            else:
                continue
            if not sub:
                continue

            evidence_list.append(
                NormalizedEvidenceRecord(
                    evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    source_tool="subfinder:passive",
                    source_type=self.worker_type,
                    source_url=f"worker://subfinder/{safe_host}",
                    target_identifier=masked_target,
                    target_type=target_type,
                    observed_entity_type="subdomain",
                    observed_entity_value=sub,
                    finding_summary=f"Passive subdomain '{sub}' discovered for '{safe_host}' via {', '.join(sources)}.",
                    raw_reference_hash=compute_raw_reference_hash({"host": sub, "sources": sources}),
                    collected_at=utc_now_iso(),
                    event_timestamp=None,
                    confidence_score=0.72 if len(sources) >= 2 else 0.55,
                    verification_status="corroborated" if len(sources) >= 2 else "unverified",
                    classification="corroborated_indicator" if len(sources) >= 2 else "unverified_indicator",
                    false_positive_risk="low" if len(sources) >= 2 else "medium",
                    contradiction_flags=[],
                    metadata={"parent_domain": safe_host, "passive_sources": sources},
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


class BBOTWorkerAdapter:
    """Isolated BBOT scoped passive reconnaissance worker adapter."""

    tool_name = "bbot"
    worker_type = "passive_recon_worker"
    supported_types = frozenset({"domain", "ip", "url"})

    def __init__(
        self,
        settings: Settings,
        worker_client: IsolatedWorkerClient,
        *,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
    ) -> None:
        self.settings = settings
        self.client = worker_client
        self._dns_resolver = dns_resolver

    def is_configured(self) -> bool:
        return bool(self.settings.bbot_worker_url)

    def health(self) -> dict[str, Any]:
        return self.client.check_health(
            self.tool_name,
            f"{self.settings.bbot_worker_url}/health" if self.settings.bbot_worker_url else "",
            sign_as_worker=True,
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
                error_message="BBOT isolated worker is not configured (BBOT_WORKER_URL missing).",
            )

        try:
            safe_host = validate_external_target_not_private(
                target_type, target_value, dns_resolver=self._dns_resolver
            )
        except SSRFBlockedError as exc:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message=f"SSRF/private target blocked before BBOT dispatch: {exc}",
            )

        res = self.client.call_json(
            method="POST",
            url=f"{self.settings.bbot_worker_url}/v1/bbot/scan",
            json_body={
                "target": safe_host,
                "flags": ["passive", "safe"],
                "scope_strict": True,
                "search_id": search_id,
                "timeout_seconds": int(min(self.settings.worker_timeout_seconds, 90)),
            },
            sign_as_worker=True,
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
        if not isinstance(payload, dict) or not isinstance(payload.get("events"), list):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="BBOT worker returned invalid payload (expected 'events' list).",
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        type_map = {
            "DNS_NAME": "subdomain",
            "IP_ADDRESS": "ip",
            "ASN": "asn",
            "EMAIL_ADDRESS": "email",
            "TECHNOLOGY": "service",
            "URL": "url",
        }
        evidence_list: list[NormalizedEvidenceRecord] = []
        for ev in payload["events"][:100]:
            if not isinstance(ev, dict):
                continue
            ev_type = str(ev.get("type") or "INDICATOR").upper()
            ev_data = ev.get("data")
            ev_val = str(ev_data if not isinstance(ev_data, dict) else ev_data.get("value") or json.dumps(ev_data))
            mod = str(ev.get("module") or "bbot")
            obs_type = type_map.get(ev_type, "indicator")
            evidence_list.append(
                NormalizedEvidenceRecord(
                    evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    source_tool=f"bbot:{mod}",
                    source_type=self.worker_type,
                    source_url=f"worker://bbot/{safe_host}",
                    target_identifier=masked_target,
                    target_type=target_type,
                    observed_entity_type=obs_type,
                    observed_entity_value=ev_val,
                    finding_summary=f"BBOT passive module '{mod}' observed {ev_type}: {ev_val}",
                    raw_reference_hash=compute_raw_reference_hash(ev),
                    collected_at=utc_now_iso(),
                    event_timestamp=ev.get("timestamp"),
                    confidence_score=0.62,
                    verification_status="unverified",
                    classification="unverified_indicator",
                    false_positive_risk="medium",
                    contradiction_flags=[],
                    metadata={"bbot_event_type": ev_type, "bbot_module": mod, "scope_host": safe_host},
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


class NucleiActiveWorkerAdapter:
    """Strictly controlled Nuclei active-assessment worker adapter.

    NEVER executes unless:
      1. `settings.active_assessment_enabled` is True
      2. `execution_mode == 'authorised_active'`
      3. Target passes SSRF / private-IP / DNS-rebinding checks
      4. Active, non-expired authorisation exists in `active_scan_authorisations`
         for the officer's Cyber Cell (or HQ)
      5. Requested templates are within `settings.active_scan_approved_templates`
    """

    tool_name = "nuclei"
    worker_type = "active_assessment_worker"
    supported_types = frozenset({"domain", "ip", "url"})

    def __init__(
        self,
        settings: Settings,
        worker_client: IsolatedWorkerClient,
        db: Database,
        *,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
    ) -> None:
        self.settings = settings
        self.client = worker_client
        self.db = db
        self._dns_resolver = dns_resolver

    def is_configured(self) -> bool:
        return bool(self.settings.nuclei_worker_url)

    def health(self) -> dict[str, Any]:
        h = self.client.check_health(
            self.tool_name,
            f"{self.settings.nuclei_worker_url}/health" if self.settings.nuclei_worker_url else "",
            sign_as_worker=True,
        )
        h["active_assessment_enabled"] = self.settings.active_assessment_enabled
        return h

    def _find_valid_authorisation(
        self,
        *,
        target_host: str,
        cyber_cell_id: Optional[str],
    ) -> Optional[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM active_scan_authorisations
                WHERE LOWER(target_host) = ? AND status = 'active'
                ORDER BY created_at DESC
                """,
                (target_host.lower(),),
            ).fetchall()
        for row in rows:
            row_cell = row["cyber_cell_id"]
            if row_cell is not None and row_cell != cyber_cell_id:
                continue
            raw_exp = row["expires_at"]
            exp_dt = raw_exp if isinstance(raw_exp, datetime) else datetime.fromisoformat(str(raw_exp))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt > now:
                return dict(row)
        return None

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
        execution_mode: str = "passive",
        requested_templates: Optional[list[str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> AdapterExecutionOutput:
        # Gate 1: Global active-assessment switch
        if not self.settings.active_assessment_enabled:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message="Active assessment (Nuclei) is disabled by server policy (ACTIVE_ASSESSMENT_ENABLED=false).",
            )

        # Gate 2: Explicit authorised_active mode required
        if execution_mode != "authorised_active":
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message="Nuclei requires explicit execution_mode='authorised_active'.",
            )

        # Gate 3: Strict SSRF / private IP / DNS rebinding validation
        try:
            safe_host = validate_external_target_not_private(
                target_type, target_value, dns_resolver=self._dns_resolver
            )
        except SSRFBlockedError as exc:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message=f"SSRF/private target blocked before Nuclei active assessment: {exc}",
            )

        # Gate 4: Explicit active authorisation record in DB (and optional global allowlist)
        auth_rec = self._find_valid_authorisation(target_host=safe_host, cyber_cell_id=cyber_cell_id)
        if not auth_rec:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message=(
                    f"Unauthorised active scan blocked: no active, non-expired authorisation record "
                    f"exists for '{safe_host}' in this Cyber Cell."
                ),
            )
        if self.settings.active_scan_allowlist and safe_host.lower() not in self.settings.active_scan_allowlist:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message=(
                    f"Target '{safe_host}' is not in server-side ACTIVE_SCAN_ALLOWLIST."
                ),
            )

        # Gate 5: Strict approved-template enforcement
        server_approved = set(self.settings.active_scan_approved_templates)
        auth_templates = set(json.loads(auth_rec.get("approved_templates_json") or "[]"))
        allowed_pool = server_approved.intersection(auth_templates) if auth_templates else server_approved
        chosen_templates = requested_templates or sorted(allowed_pool)
        disallowed = [t for t in chosen_templates if t not in allowed_pool]
        if disallowed or not chosen_templates:
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="blocked_policy",
                error_message=f"Disallowed or empty Nuclei template selection: {disallowed}.",
            )

        if not self.is_configured():
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="not_configured",
                error_message="Nuclei isolated worker is not configured (NUCLEI_WORKER_URL missing).",
            )

        res = self.client.call_json(
            method="POST",
            url=f"{self.settings.nuclei_worker_url}/v1/nuclei/assess",
            json_body={
                "target": target_value,
                "safe_host": safe_host,
                "authorisation_id": auth_rec["auth_id"],
                "lawful_authority_ref": auth_rec["lawful_authority_ref"],
                "templates": chosen_templates,
                "restrict_local_network_access": True,
                "search_id": search_id,
                "timeout_seconds": int(min(self.settings.worker_timeout_seconds, 90)),
            },
            sign_as_worker=True,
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
        if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
            return AdapterExecutionOutput(
                tool_name=self.tool_name,
                worker_type=self.worker_type,
                status="failed",
                error_message="Nuclei worker returned invalid payload (expected 'findings' list).",
                attempts=res.attempts,
                duration_ms=res.duration_ms,
            )

        evidence_list: list[NormalizedEvidenceRecord] = []
        for item in payload["findings"][:100]:
            if not isinstance(item, dict):
                continue
            tmpl_id = str(item.get("template-id") or item.get("template_id") or "unknown")
            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            severity = str(info.get("severity") or item.get("severity") or "info").lower()
            name = str(info.get("name") or tmpl_id)
            matched_at = str(item.get("matched-at") or item.get("matched_at") or target_value)
            conf = 0.85 if severity in ("critical", "high") else (0.72 if severity == "medium" else 0.55)
            evidence_list.append(
                NormalizedEvidenceRecord(
                    evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
                    search_id=search_id,
                    case_id=case_id,
                    cyber_cell_id=cyber_cell_id,
                    officer_id=officer_id,
                    source_tool=f"nuclei:{tmpl_id}",
                    source_type=self.worker_type,
                    source_url=matched_at,
                    target_identifier=masked_target,
                    target_type=target_type,
                    observed_entity_type="vulnerability" if severity in ("critical", "high", "medium") else "service",
                    observed_entity_value=f"{tmpl_id}@{safe_host}",
                    finding_summary=f"Authorised Nuclei check [{severity.upper()}] {name} matched at {matched_at}.",
                    raw_reference_hash=compute_raw_reference_hash(item),
                    collected_at=utc_now_iso(),
                    event_timestamp=item.get("timestamp"),
                    confidence_score=conf,
                    verification_status="corroborated" if severity in ("critical", "high") else "unverified",
                    classification="corroborated_indicator" if severity in ("critical", "high") else "unverified_indicator",
                    false_positive_risk="low" if severity in ("critical", "high") else "medium",
                    contradiction_flags=[],
                    metadata={
                        "template_id": tmpl_id,
                        "severity": severity,
                        "authorisation_id": auth_rec["auth_id"],
                        "lawful_authority_ref": auth_rec["lawful_authority_ref"],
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
