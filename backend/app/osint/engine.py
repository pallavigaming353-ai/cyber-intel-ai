"""Central OSINT Orchestration Engine with per-officer rate limiting, quality enrichment, and planning."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Optional

import httpx

from app.config import Settings
from app.osint.adapters_scaffold import (
    PhoneOSINTAdapter,
    SocialOSINTAdapter,
    ThreatOSINTAdapter,
    UsernameOSINTAdapter,
    WebOSINTAdapter,
)
from app.osint.base import OSINTAdapter, OSINTFinding
from app.osint.domain import DomainOSINTAdapter
from app.osint.email_intel import EmailOSINTAdapter
from app.osint.ip_intel import IPOSINTAdapter
from app.osint.quality import build_intelligence_plan, enrich_finding_quality


class RateLimitExceededError(Exception):
    """Raised when an officer exceeds the per-minute OSINT query rate limit."""


class OSINTOrchestrator:
    def __init__(
        self,
        settings: Settings,
        http_client_factory: Optional[Callable[[], httpx.Client]] = None,
    ) -> None:
        self.settings = settings
        # Disable automatic redirects so every redirect hop is explicitly SSRF-validated
        self._http_client_factory = http_client_factory or (
            lambda: httpx.Client(timeout=settings.osint_http_timeout_seconds, follow_redirects=False)
        )
        self._adapters: dict[str, OSINTAdapter] = {
            "domain": DomainOSINTAdapter(),
            "ip": IPOSINTAdapter(),
            "email": EmailOSINTAdapter(),
            "phone": PhoneOSINTAdapter(),
            "username": UsernameOSINTAdapter(),
            "social": SocialOSINTAdapter(),
            "web": WebOSINTAdapter(),
            "threat": ThreatOSINTAdapter(),
        }
        self._lock = threading.Lock()
        self._officer_windows: dict[str, deque[float]] = defaultdict(deque)

    def list_modules(self) -> list[dict[str, Any]]:
        return [
            {
                "module": adapter.module_name,
                "display_name": adapter.display_name,
                "implementation_status": adapter.implementation_status,
                "requires_api_key": adapter.requires_api_key,
                "free_tier_notes": adapter.free_tier_notes,
                "compliance_notice": adapter.compliance_notice,
            }
            for adapter in self._adapters.values()
        ]

    def plan(self, *, target: str, identifier_type: Optional[str] = None) -> dict[str, Any]:
        return build_intelligence_plan(
            target=target,
            identifier_type=identifier_type,
            available_modules=self.list_modules(),
        )

    def check_rate_limit(self, officer_id: str) -> tuple[int, bool]:
        """Record a query timestamp for `officer_id`.

        Returns `(queries_in_last_minute, is_suspicious_burst)`.
        Raises `RateLimitExceededError` if hard limit exceeded.
        """
        now = time.time()
        with self._lock:
            window = self._officer_windows[officer_id]
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= self.settings.osint_rate_limit_per_minute:
                raise RateLimitExceededError(
                    f"OSINT rate limit exceeded ({self.settings.osint_rate_limit_per_minute} queries/min)."
                )
            window.append(now)
            count = len(window)
            is_burst = count >= self.settings.osint_burst_alert_threshold
            return count, is_burst

    def execute(
        self,
        *,
        modules: list[str],
        target: str,
    ) -> list[OSINTFinding]:
        all_findings: list[OSINTFinding] = []
        with self._http_client_factory() as client:
            for mod_name in modules:
                adapter = self._adapters.get(mod_name)
                if not adapter:
                    raise ValueError(f"Unsupported OSINT module: '{mod_name}'")
                findings = adapter.run(target, client, self.settings)
                for finding in findings:
                    enrich_finding_quality(finding, target)
                all_findings.extend(findings)
        return all_findings
