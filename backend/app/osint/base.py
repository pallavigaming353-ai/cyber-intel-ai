"""Base OSINT adapter contract and resilient HTTP fetch helpers.

Guarantees:
- Never fabricates intelligence results.
- Strictly distinguishes `found`, `not_found` (negative finding), `unavailable`
  (provider outage/timeout/invalid response), `rate_limited`, and `not_configured`.
- Every finding carries `source_name`, `source_url`, and UTC `collected_at`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx

from app.config import Settings
from app.database import utc_now_iso
from app.models import DataStatus


@dataclass
class OSINTFinding:
    module: str
    category: str
    source_name: str
    source_url: str
    data_status: DataStatus
    summary: str
    confidence: str = "unverified"
    verification_status: str = "unverified"
    collected_at: str = field(default_factory=utc_now_iso)
    data: dict[str, Any] = field(default_factory=dict)


class OSINTAdapter(ABC):
    module_name: str
    display_name: str
    implementation_status: str  # "live" | "adapter_ready"
    requires_api_key: list[str]
    free_tier_notes: str
    compliance_notice: str

    @abstractmethod
    def run(
        self,
        target: str,
        http_client: httpx.Client,
        settings: Settings,
    ) -> list[OSINTFinding]:
        """Execute lawful public-source intelligence lookups for `target`."""


def safe_get_json(
    http_client: httpx.Client,
    url: str,
    *,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 8.0,
) -> tuple[str, Any, Optional[str]]:
    """Perform a resilient HTTP GET returning `(outcome, payload, error_detail)`.

    Outcomes:
      - "ok"               : HTTP 200 with valid JSON payload
      - "not_found"        : HTTP 404 (genuine negative finding)
      - "rate_limited"     : HTTP 429
      - "invalid_response" : HTTP 200 with corrupted/non-JSON body
      - "unavailable"      : Network outage, timeout, DNS failure, or 5xx/other error
    """
    req_headers = {"User-Agent": "CyberIntelAI-OSINT/0.2 (Authorised-Lawful-OSINT)"}
    if headers:
        req_headers.update(headers)

    try:
        resp = http_client.get(url, params=params, headers=req_headers, timeout=timeout)
    except httpx.TimeoutException:
        return "unavailable", None, "Provider request timed out"
    except httpx.HTTPError as exc:
        return "unavailable", None, f"Network/provider error: {exc.__class__.__name__}"

    if resp.status_code == 404:
        return "not_found", None, None
    if resp.status_code == 429:
        return "rate_limited", None, "Upstream provider rate limit reached"
    if resp.status_code in (401, 403):
        return "unavailable", None, f"Upstream authentication/access rejected (HTTP {resp.status_code})"
    if resp.status_code >= 500:
        return "unavailable", None, f"Upstream provider outage (HTTP {resp.status_code})"
    if resp.status_code != 200:
        return "unavailable", None, f"Unexpected HTTP status {resp.status_code}"

    try:
        data = resp.json()
    except ValueError:
        return "invalid_response", None, "Upstream provider returned malformed non-JSON response"

    return "ok", data, None


def status_from_outcome(outcome: str) -> DataStatus:
    if outcome == "ok":
        return DataStatus.FOUND
    if outcome == "not_found":
        return DataStatus.NOT_FOUND
    if outcome == "rate_limited":
        return DataStatus.RATE_LIMITED
    return DataStatus.UNAVAILABLE
