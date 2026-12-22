"""Concurrent OSINT Investigation Orchestrator.

Handles:
- Identifier validation & canonical normalization.
- Automatic or explicit provider selection & investigation plan preview.
- Bounded concurrency (ThreadPoolExecutor), per-provider timeout, transient retries.
- Per-run cancellation tokens.
- Persistence of runs, provider executions, normalized observations, Evidence Vault
  snapshots, entity correlation graph, timeline events, and immutable audit events.
- Partial-result safety: one failing/unconfigured provider never aborts the run.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import defaultdict, deque
from concurrent.futures import (
    ThreadPoolExecutor,
    TimeoutError as FuturesTimeoutError,
    wait as futures_wait,
)
from typing import Any, Callable, Optional

import httpx

from app.audit import normalize_audit_timestamp, record_audit_event
from app.config import Settings
from app.correlation.engine import correlate_observation
from app.database import Database, utc_now_iso
from app.evidence.vault import EvidenceVault
from app.osint.base import (
    ErrorClass,
    ExecutionStatus,
    ProviderAdapter,
    ProviderContext,
    ProviderResult,
)
from app.osint.registry import ProviderRegistry, build_default_registry
from app.osint.tool_runner import ControlledToolRunner
from app.osint.validators import normalize_identifier

_RETRYABLE_ERRORS = frozenset({ErrorClass.TIMEOUT, ErrorClass.UPSTREAM_ERROR})


class RateLimitExceededError(RuntimeError):
    """Raised when an officer exceeds osint_rate_limit_per_minute."""


class InvestigationOrchestrator:
    def __init__(
        self,
        *,
        settings: Settings,
        db: Database,
        vault: EvidenceVault,
        registry: Optional[ProviderRegistry] = None,
        http_client_factory: Optional[Callable[[], httpx.Client]] = None,
        dns_resolver: Any = None,
        tool_runner: Optional[ControlledToolRunner] = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.vault = vault
        self.registry = registry or build_default_registry()
        self.http_client_factory = http_client_factory or (
            lambda: httpx.Client(follow_redirects=False, timeout=settings.osint_http_timeout_seconds)
        )
        self.dns_resolver = dns_resolver
        self.tool_runner = tool_runner or ControlledToolRunner(
            default_timeout=settings.osint_tool_timeout_seconds,
            max_output_bytes=settings.osint_tool_max_output_bytes,
        )
        self._cancel_events: dict[str, threading.Event] = {}
        self._cancel_lock = threading.Lock()
        self._rate_hits: dict[str, deque[float]] = defaultdict(deque)
        self._rate_lock = threading.Lock()

    def _check_rate_limit(self, officer_id: str) -> None:
        now = time.time()
        with self._rate_lock:
            win = self._rate_hits[officer_id]
            while win and now - win[0] > 60.0:
                win.popleft()
            if len(win) >= self.settings.osint_rate_limit_per_minute:
                raise RateLimitExceededError(
                    f"OSINT rate limit exceeded ({self.settings.osint_rate_limit_per_minute} runs/minute)."
                )
            win.append(now)

    def build_plan(
        self,
        identifier_type: str,
        raw_value: str,
        *,
        requested_providers: Optional[list[str]] = None,
        use_mock: bool = False,
    ) -> dict[str, Any]:
        normalized = normalize_identifier(identifier_type, raw_value)
        selected = self.registry.select_providers(
            identifier_type,
            settings=self.settings,
            requested=requested_providers,
            use_mock=use_mock,
            tool_runner=self.tool_runner,
        )
        return {
            "identifier_type": identifier_type,
            "normalized_target": normalized,
            "use_mock": use_mock,
            "providers": [
                p.health(self.settings, tool_runner=self.tool_runner).__dict__ for p in selected
            ],
        }

    def cancel_run(self, run_id: str) -> bool:
        with self._cancel_lock:
            ev = self._cancel_events.get(run_id)
            if ev is not None:
                ev.set()
        with self.db.connection() as conn:
            updated = conn.execute(
                "UPDATE osint_runs SET cancel_requested = ?, status = CASE WHEN status IN ('pending','running') THEN 'cancelled' ELSE status END WHERE run_id = ?",
                (self.db.bool_val(True), run_id),
            ).rowcount
        return updated > 0

    def _execute_one(
        self,
        provider: ProviderAdapter,
        identifier_type: str,
        target: str,
        cancel_event: threading.Event,
    ) -> ProviderResult:
        if cancel_event.is_set():
            return ProviderResult(
                provider_name=provider.name,
                category=provider.category.value,
                status=ExecutionStatus.CANCELLED,
                source_type=provider.source_type,
                error_class=ErrorClass.CANCELLED,
                error_message="Run cancelled before execution.",
            )

        max_attempts = 1 + max(0, min(provider.max_retries, self.settings.osint_max_retries))
        last_result: Optional[ProviderResult] = None
        total_ms = 0

        for attempt in range(1, max_attempts + 1):
            if cancel_event.is_set():
                return ProviderResult(
                    provider_name=provider.name,
                    category=provider.category.value,
                    status=ExecutionStatus.CANCELLED,
                    source_type=provider.source_type,
                    error_class=ErrorClass.CANCELLED,
                    duration_ms=total_ms,
                    attempt_count=attempt,
                )
            started = time.monotonic()
            try:
                with self.http_client_factory() as client:
                    ctx = ProviderContext(
                        settings=self.settings,
                        http_client=client,
                        dns_resolver=self.dns_resolver,
                        tool_runner=self.tool_runner,
                        cancel_event=cancel_event,
                    )
                    res = provider.execute(identifier_type, target, ctx)
            except Exception as exc:
                res = ProviderResult(
                    provider_name=provider.name,
                    category=provider.category.value,
                    status=ExecutionStatus.ERROR,
                    source_type=provider.source_type,
                    error_class=ErrorClass.UPSTREAM_ERROR,
                    error_message=f"{exc.__class__.__name__}: {str(exc)[:200]}",
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            res.attempt_count = attempt
            total_ms += res.duration_ms
            last_result = res

            if res.error_class not in _RETRYABLE_ERRORS or attempt == max_attempts:
                res.duration_ms = total_ms
                return res
            time.sleep(0.25)

        assert last_result is not None
        last_result.duration_ms = total_ms
        return last_result

    def execute_run(
        self,
        *,
        case_id: str,
        identifier_type: str,
        raw_value: str,
        lawful_purpose: str,
        officer_user_id: str,
        officer_id: str,
        requested_providers: Optional[list[str]] = None,
        use_mock: bool = False,
        ip_address: Optional[str] = None,
    ) -> dict[str, Any]:
        self._check_rate_limit(officer_id)
        target = normalize_identifier(identifier_type, raw_value)
        providers = self.registry.select_providers(
            identifier_type,
            settings=self.settings,
            requested=requested_providers,
            use_mock=use_mock,
            tool_runner=self.tool_runner,
        )
        if not providers:
            raise ValueError(f"No OSINT providers available for identifier type '{identifier_type}'.")

        started_iso = utc_now_iso()
        with self.db.connection() as conn:
            run_id = self.db.generate_next_run_id(conn)
            conn.execute(
                """
                INSERT INTO osint_runs (
                    run_id, case_id, requested_by_user_id, requested_by_officer_id,
                    identifier_type, identifier_value, lawful_purpose,
                    providers_requested_json, use_mock, status, cancel_requested, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?)
                """,
                (
                    run_id,
                    case_id,
                    officer_user_id,
                    officer_id,
                    identifier_type,
                    target,
                    lawful_purpose.strip(),
                    json.dumps([p.name for p in providers]),
                    self.db.bool_val(use_mock),
                    self.db.bool_val(False),
                    started_iso,
                ),
            )
            record_audit_event(
                conn,
                action="osint.run_started",
                actor_user_id=officer_user_id,
                actor_officer_id=officer_id,
                severity="info",
                target_type="osint_run",
                target_id=run_id,
                ip_address=ip_address,
                details={
                    "case_id": case_id,
                    "identifier_type": identifier_type,
                    "providers": [p.name for p in providers],
                    "use_mock": use_mock,
                },
            )

        cancel_event = threading.Event()
        with self._cancel_lock:
            self._cancel_events[run_id] = cancel_event

        results: list[ProviderResult] = []
        max_workers = max(1, min(self.settings.osint_max_concurrency, len(providers)))
        per_provider_timeout = max(5.0, self.settings.osint_http_timeout_seconds * 4.0)

        timed_out_any = False
        pool = ThreadPoolExecutor(max_workers=max_workers)
        try:
            future_map = {
                pool.submit(self._execute_one, p, identifier_type, target, cancel_event): p
                for p in providers
            }
            done, not_done = futures_wait(future_map.keys(), timeout=per_provider_timeout)
            for fut in done:
                provider = future_map[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    res = ProviderResult(
                        provider_name=provider.name,
                        category=provider.category.value,
                        status=ExecutionStatus.ERROR,
                        source_type=provider.source_type,
                        error_class=ErrorClass.UPSTREAM_ERROR,
                        error_message=str(exc)[:200],
                    )
                results.append(res)
            for fut in not_done:
                timed_out_any = True
                provider = future_map[fut]
                cancel_event.set()
                fut.cancel()
                results.append(
                    ProviderResult(
                        provider_name=provider.name,
                        category=provider.category.value,
                        status=ExecutionStatus.TIMEOUT,
                        source_type=provider.source_type,
                        error_class=ErrorClass.TIMEOUT,
                        error_message=f"Provider exceeded {per_provider_timeout:.1f}s timeout.",
                    )
                )
        finally:
            pool.shutdown(wait=not timed_out_any, cancel_futures=timed_out_any)
            with self._cancel_lock:
                self._cancel_events.pop(run_id, None)

        # Persist provider executions, observations, evidence snapshots, correlation & timeline
        ok_count = 0
        no_data_count = 0
        unconf_count = 0
        err_count = 0
        cancelled_count = 0
        total_obs = 0
        evidence_created = 0

        completed_iso = utc_now_iso()
        with self.db.connection() as conn:
            for res in results:
                if res.status == ExecutionStatus.OK:
                    ok_count += 1
                elif res.status == ExecutionStatus.NO_DATA:
                    no_data_count += 1
                elif res.status == ExecutionStatus.NOT_CONFIGURED:
                    unconf_count += 1
                elif res.status == ExecutionStatus.CANCELLED:
                    cancelled_count += 1
                else:
                    err_count += 1

                conn.execute(
                    """
                    INSERT INTO provider_executions (
                        id, run_id, case_id, provider_name, category, source_type,
                        status, error_class, error_message, attempt_count,
                        duration_ms, observation_count, started_at, completed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        run_id,
                        case_id,
                        res.provider_name,
                        res.category,
                        res.source_type,
                        res.status.value,
                        res.error_class.value,
                        res.error_message,
                        res.attempt_count,
                        res.duration_ms,
                        len(res.observations),
                        started_iso,
                        completed_iso,
                    ),
                )

                for obs in res.observations:
                    obs_id = str(uuid.uuid4())
                    obs_hash = obs.finalize_hash()
                    conn.execute(
                        """
                        INSERT INTO osint_observations (
                            id, run_id, case_id, provider_name, category,
                            source_name, source_url, source_type, data_status,
                            observation_type, entity_type, entity_value, summary,
                            raw_payload_json, normalized_json, confidence,
                            confidence_rationale, verification_status,
                            freshness_status, limitations, evidence_sha256, retrieved_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?, ?, ?)
                        """,
                        (
                            obs_id,
                            run_id,
                            case_id,
                            obs.provider_name,
                            obs.category,
                            obs.source_name,
                            obs.source_url,
                            obs.source_type,
                            obs.data_status,
                            obs.observation_type,
                            obs.entity_type,
                            obs.entity_value,
                            obs.summary,
                            json.dumps(obs.raw_payload, sort_keys=True, default=str),
                            json.dumps(obs.normalized, sort_keys=True, default=str),
                            obs.confidence,
                            obs.confidence_rationale,
                            obs.freshness_status,
                            obs.limitations,
                            obs_hash,
                            obs.retrieved_at,
                        ),
                    )
                    correlate_observation(
                        conn,
                        case_id=case_id,
                        run_id=run_id,
                        observation_id=obs_id,
                        identifier_type=identifier_type,
                        target_value=target,
                        obs=obs,
                    )
                    total_obs += 1

            if cancelled_count == len(results) and results:
                final_status = "cancelled"
            elif (ok_count > 0 or no_data_count > 0) and err_count == 0 and unconf_count == 0:
                final_status = "completed"
            elif (ok_count > 0 or no_data_count > 0) and (err_count > 0 or unconf_count > 0):
                final_status = "partial"
            elif err_count == 0 and unconf_count > 0:
                final_status = "partial"
            else:
                final_status = "failed"

            summary = {
                "providers_total": len(results),
                "ok": ok_count,
                "no_data": no_data_count,
                "not_configured": unconf_count,
                "errors": err_count,
                "cancelled": cancelled_count,
                "observations": total_obs,
            }
            conn.execute(
                """
                UPDATE osint_runs
                SET status = ?, completed_at = ?, summary_json = ?
                WHERE run_id = ?
                """,
                (final_status, completed_iso, json.dumps(summary), run_id),
            )
            record_audit_event(
                conn,
                action="osint.run_completed",
                actor_user_id=officer_user_id,
                actor_officer_id=officer_id,
                severity="info",
                target_type="osint_run",
                target_id=run_id,
                ip_address=ip_address,
                details={"case_id": case_id, "status": final_status, **summary},
            )

        # Preserve immutable raw run snapshot into the Evidence Vault
        if total_obs > 0:
            snapshot_bytes = json.dumps(
                {
                    "run_id": run_id,
                    "case_id": case_id,
                    "target": {"type": identifier_type, "value": target},
                    "use_mock": use_mock,
                    "captured_at": completed_iso,
                    "results": [
                        {
                            "provider_name": r.provider_name,
                            "status": r.status.value,
                            "observations": [o.raw_payload for o in r.observations],
                        }
                        for r in results
                    ],
                },
                sort_keys=True,
                indent=2,
                default=str,
            ).encode("utf-8")
            self.vault.store_artifact(
                case_id=case_id,
                run_id=run_id,
                artifact_name=f"{run_id}_osint_snapshot.json",
                artifact_type="osint_snapshot",
                content_type="application/json",
                raw_bytes=snapshot_bytes,
                source_name="CYBER INTEL AI Orchestrator",
                acquisition_method="automated_public_osint" if not use_mock else "controlled_mock_test",
                collected_by_user_id=officer_user_id,
                collected_by_officer_id=officer_id,
                metadata={"run_id": run_id, "use_mock": use_mock, "observation_count": total_obs},
                ip_address=ip_address,
            )
            evidence_created = 1

        run_detail = self.get_run(run_id)
        assert run_detail is not None
        run_detail["evidence_created"] = evidence_created
        return run_detail

    def get_run(self, run_id: str) -> Optional[dict[str, Any]]:
        with self.db.connection() as conn:
            r = conn.execute("SELECT * FROM osint_runs WHERE run_id = ?", (run_id,)).fetchone()
            if not r:
                return None
            execs = conn.execute(
                "SELECT * FROM provider_executions WHERE run_id = ? ORDER BY provider_name ASC",
                (run_id,),
            ).fetchall()
            obs = conn.execute(
                "SELECT * FROM osint_observations WHERE run_id = ? ORDER BY retrieved_at ASC",
                (run_id,),
            ).fetchall()
        return {
            "run_id": r["run_id"],
            "case_id": r["case_id"],
            "requested_by_officer_id": r["requested_by_officer_id"],
            "identifier_type": r["identifier_type"],
            "identifier_value": r["identifier_value"],
            "lawful_purpose": r["lawful_purpose"],
            "providers_requested": json.loads(r["providers_requested_json"] or "[]"),
            "use_mock": bool(r["use_mock"]),
            "status": r["status"],
            "cancel_requested": bool(r["cancel_requested"]),
            "started_at": normalize_audit_timestamp(r["started_at"]),
            "completed_at": normalize_audit_timestamp(r["completed_at"]) if r["completed_at"] else None,
            "summary": json.loads(r["summary_json"] or "{}"),
            "provider_executions": [
                {
                    "id": e["id"],
                    "provider_name": e["provider_name"],
                    "category": e["category"],
                    "source_type": e["source_type"],
                    "status": e["status"],
                    "error_class": e["error_class"],
                    "error_message": e["error_message"],
                    "attempt_count": int(e["attempt_count"]),
                    "duration_ms": int(e["duration_ms"]),
                    "observation_count": int(e["observation_count"]),
                    "started_at": normalize_audit_timestamp(e["started_at"]),
                    "completed_at": normalize_audit_timestamp(e["completed_at"]) if e["completed_at"] else None,
                }
                for e in execs
            ],
            "observations": [self._obs_row_to_dict(o) for o in obs],
        }

    def list_runs_for_case(self, case_id: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn:
            run_rows = conn.execute(
                "SELECT run_id FROM osint_runs WHERE case_id = ? ORDER BY started_at DESC",
                (case_id,),
            ).fetchall()
        out = []
        for rr in run_rows:
            detail = self.get_run(rr["run_id"])
            if detail:
                out.append(detail)
        return out

    def list_observations_for_case(self, case_id: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM osint_observations WHERE case_id = ? ORDER BY retrieved_at DESC",
                (case_id,),
            ).fetchall()
        return [self._obs_row_to_dict(r) for r in rows]

    @staticmethod
    def _obs_row_to_dict(o: Any) -> dict[str, Any]:
        return {
            "id": o["id"],
            "run_id": o["run_id"],
            "case_id": o["case_id"],
            "provider_name": o["provider_name"],
            "category": o["category"],
            "source_name": o["source_name"],
            "source_url": o["source_url"],
            "source_type": o["source_type"],
            "data_status": o["data_status"],
            "observation_type": o["observation_type"],
            "entity_type": o["entity_type"],
            "entity_value": o["entity_value"],
            "summary": o["summary"],
            "raw_payload": json.loads(o["raw_payload_json"] or "{}"),
            "normalized": json.loads(o["normalized_json"] or "{}"),
            "confidence": o["confidence"],
            "confidence_rationale": o["confidence_rationale"],
            "verification_status": o["verification_status"],
            "freshness_status": o["freshness_status"],
            "limitations": o["limitations"],
            "evidence_sha256": o["evidence_sha256"],
            "retrieved_at": normalize_audit_timestamp(o["retrieved_at"]),
        }
