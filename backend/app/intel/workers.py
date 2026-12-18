"""Isolated Worker Service Client, Service-to-Service Auth, Health Checks & SSRF Guard.

Architecture rules enforced here:
- External tools (Subfinder, BBOT, Nuclei, IntelOwl, OpenCTI, MISP) NEVER run as
  unsandboxed subprocesses inside the Render web API container.
- All calls to internal isolated workers carry HMAC-SHA256 service authentication
  (`X-CIA-Service`, `X-CIA-Timestamp`, `X-CIA-Signature`) and Bearer token when
  `WORKER_SHARED_SECRET` is configured.
- Bounded timeouts, bounded retries (transient 5xx/timeouts only — never retrying
  4xx/policy/SSRF errors), concurrency semaphore, and cancellation tokens protect
  the API from worker hangs or overload.
- Every user-supplied target host/IP/URL is validated against SSRF & private/link-local
  IP ranges BEFORE dispatching to any passive or active worker.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import httpx

from app.config import Settings
from app.database import utc_now_iso
from app.osint.base import (
    SSRFBlockedError,
    is_public_routable_ip,
    resolve_host_ips,
    validate_public_http_url,
)


def compute_worker_signature(
    secret: str,
    timestamp: str,
    body_bytes: bytes,
    *,
    nonce: str = "",
) -> str:
    """Compute HMAC-SHA256 signature for internal API <-> worker authentication."""
    if nonce:
        msg = f"{timestamp}.{nonce}.".encode("ascii") + body_bytes
    else:
        msg = timestamp.encode("ascii") + b"." + body_bytes
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_worker_signature(
    secret: str,
    timestamp: str,
    signature: str,
    body_bytes: bytes,
    *,
    nonce: str = "",
    max_skew_seconds: int = 300,
) -> bool:
    """Verify HMAC-SHA256 signature on worker side with replay-window protection."""
    if not secret or not timestamp or not signature:
        return False
    try:
        ts_val = int(timestamp)
    except ValueError:
        return False
    if abs(int(time.time()) - ts_val) > max_skew_seconds:
        return False
    expected = compute_worker_signature(secret, timestamp, body_bytes, nonce=nonce)
    return hmac.compare_digest(expected, signature)


def validate_external_target_not_private(
    target_type: str,
    target_value: str,
    *,
    dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> str:
    """Reject loopback, RFC1918 private, link-local, metadata, or internal targets
    before dispatching to ANY recon or active-assessment worker.
    """
    val = (target_value or "").strip()
    if not val:
        raise SSRFBlockedError("Target cannot be empty.")

    if target_type in ("url", "profile_url"):
        _scheme, host, _port, _pinned_ip, _pinned_url = validate_public_http_url(
            val, resolver=dns_resolver
        )
        return host

    if target_type == "ip":
        if not is_public_routable_ip(val):
            raise SSRFBlockedError(
                f"Target IP '{val}' is private, loopback, link-local, or non-routable and is blocked."
            )
        return val

    if target_type == "domain":
        host = val.lower().rstrip(".")
        if (
            not host
            or host.startswith("-")
            or any(ch in host for ch in " \t\r\n;|&$`")
            or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
            or host.endswith((".local", ".internal", ".localhost", ".arpa"))
        ):
            raise SSRFBlockedError(f"Blocked internal/local or malformed domain '{host}'.")
        # If literal IP was passed as domain
        try:
            ip_obj = ipaddress.ip_address(host)
            if not is_public_routable_ip(str(ip_obj)):
                raise SSRFBlockedError(f"Domain '{host}' is a non-public IP address.")
            return host
        except ValueError:
            pass
        # ALWAYS resolve A/AAAA records (defaulting to live resolve_host_ips) to block
        # private/loopback/metadata DNS targets and DNS rebinding in production.
        resolver_fn = dns_resolver or resolve_host_ips
        try:
            ips = resolver_fn(host, 443)
        except OSError as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{host}': {exc}") from exc
        if not ips:
            raise SSRFBlockedError(f"No DNS records resolved for '{host}'.")
        for ip_str in ips:
            if not is_public_routable_ip(ip_str):
                raise SSRFBlockedError(
                    f"Domain '{host}' resolved to non-public IP '{ip_str}'."
                )
        return host

    return val


@dataclass
class WorkerCallResult:
    ok: bool
    status: str  # completed | not_configured | rate_limited | failed | cancelled | blocked_policy
    http_status: Optional[int] = None
    payload: Any = None
    error: Optional[str] = None
    attempts: int = 0
    duration_ms: float = 0.0


class IsolatedWorkerClient:
    """Resilient HTTP client for communicating with isolated worker containers and external
    threat-intelligence platforms with bounded timeouts, retries, concurrency limits, and
    cancellation support.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        http_client_factory: Optional[Callable[[], httpx.Client]] = None,
    ) -> None:
        self.settings = settings
        self._http_client_factory = http_client_factory
        self._semaphore = threading.BoundedSemaphore(max(1, settings.worker_max_concurrency))

    def _new_client(self, timeout: float) -> httpx.Client:
        if self._http_client_factory is not None:
            return self._http_client_factory()
        return httpx.Client(timeout=timeout, follow_redirects=False)

    def _build_worker_headers(self, body_bytes: bytes, extra_headers: Optional[dict[str, str]] = None) -> dict[str, str]:
        headers = {
            "User-Agent": "CyberIntelAI-Orchestrator/0.4 (Internal-Worker-Client)",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-CIA-Service": "cyber-intel-api",
        }
        if self.settings.worker_shared_secret:
            ts = str(int(time.time()))
            nonce = secrets.token_hex(16)
            sig = compute_worker_signature(
                self.settings.worker_shared_secret, ts, body_bytes, nonce=nonce
            )
            headers["X-CIA-Timestamp"] = ts
            headers["X-CIA-Nonce"] = nonce
            headers["X-CIA-Signature"] = sig
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def call_json(
        self,
        *,
        method: str,
        url: str,
        json_body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        sign_as_worker: bool = False,
        timeout: Optional[float] = None,
        max_retries: Optional[int] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> WorkerCallResult:
        """Execute a bounded, retry-safe JSON HTTP call with cancellation and failure isolation."""
        if cancel_event is not None and cancel_event.is_set():
            return WorkerCallResult(ok=False, status="cancelled", error="Job cancelled before execution.")

        eff_timeout = timeout if timeout is not None else self.settings.worker_timeout_seconds
        eff_retries = max_retries if max_retries is not None else self.settings.worker_max_retries
        body_bytes = json.dumps(json_body, sort_keys=True).encode("utf-8") if json_body is not None else b""

        req_headers = (
            self._build_worker_headers(body_bytes, headers)
            if sign_as_worker
            else {
                "User-Agent": "CyberIntelAI-Orchestrator/0.4",
                "Accept": "application/json",
                **(headers or {}),
            }
        )

        t0 = time.perf_counter()
        attempts = 0
        last_err = ""
        last_status: Optional[int] = None

        with self._semaphore:
            with self._new_client(eff_timeout) as client:
                while attempts <= eff_retries:
                    if cancel_event is not None and cancel_event.is_set():
                        return WorkerCallResult(
                            ok=False,
                            status="cancelled",
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error="Job cancelled during execution.",
                        )
                    attempts += 1
                    if sign_as_worker and attempts > 1:
                        req_headers = self._build_worker_headers(body_bytes, headers)
                    try:
                        if method.upper() == "GET":
                            resp = client.get(url, headers=req_headers, timeout=eff_timeout, follow_redirects=False)
                        else:
                            resp = client.request(
                                method.upper(),
                                url,
                                content=body_bytes if json_body is not None else None,
                                headers=req_headers,
                                timeout=eff_timeout,
                                follow_redirects=False,
                            )
                    except httpx.TimeoutException:
                        last_err = f"Worker/upstream timed out after {eff_timeout}s"
                        if attempts <= eff_retries:
                            continue
                        return WorkerCallResult(
                            ok=False,
                            status="failed",
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error=last_err,
                        )
                    except httpx.HTTPError as exc:
                        last_err = f"Worker/upstream network error: {exc.__class__.__name__}"
                        if attempts <= eff_retries:
                            continue
                        return WorkerCallResult(
                            ok=False,
                            status="failed",
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error=last_err,
                        )

                    last_status = resp.status_code
                    if resp.status_code == 429:
                        return WorkerCallResult(
                            ok=False,
                            status="rate_limited",
                            http_status=429,
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error="Upstream rate limit exceeded (HTTP 429).",
                        )

                    if resp.status_code in (401, 403):
                        return WorkerCallResult(
                            ok=False,
                            status="failed",
                            http_status=resp.status_code,
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error=f"Authentication/authorization rejected (HTTP {resp.status_code}).",
                        )

                    if 500 <= resp.status_code <= 599:
                        last_err = f"Upstream server error (HTTP {resp.status_code})"
                        if attempts <= eff_retries:
                            continue
                        return WorkerCallResult(
                            ok=False,
                            status="failed",
                            http_status=resp.status_code,
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error=last_err,
                        )

                    if resp.status_code >= 400:
                        return WorkerCallResult(
                            ok=False,
                            status="failed",
                            http_status=resp.status_code,
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error=f"Upstream rejected request (HTTP {resp.status_code}).",
                        )

                    try:
                        data = resp.json()
                    except ValueError:
                        return WorkerCallResult(
                            ok=False,
                            status="failed",
                            http_status=resp.status_code,
                            attempts=attempts,
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            error="Invalid non-JSON response payload from worker/upstream.",
                        )

                    return WorkerCallResult(
                        ok=True,
                        status="completed",
                        http_status=resp.status_code,
                        payload=data,
                        attempts=attempts,
                        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    )

        return WorkerCallResult(
            ok=False,
            status="failed",
            http_status=last_status,
            attempts=attempts,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            error=last_err or "Worker execution failed.",
        )

    def check_health(self, name: str, url: str, *, headers: Optional[dict[str, str]] = None, sign_as_worker: bool = False) -> dict[str, Any]:
        """Run an honest health check against a configured external engine or worker."""
        if not url:
            return {
                "service": name,
                "status": "not_configured",
                "checked_at": utc_now_iso(),
                "detail": "Endpoint URL not configured server-side.",
            }
        res = self.call_json(
            method="GET",
            url=url,
            headers=headers,
            sign_as_worker=sign_as_worker,
            timeout=5.0,
            max_retries=0,
        )
        return {
            "service": name,
            "status": "healthy" if res.ok else ("rate_limited" if res.status == "rate_limited" else "unhealthy"),
            "http_status": res.http_status,
            "latency_ms": res.duration_ms,
            "checked_at": utc_now_iso(),
            "detail": "OK" if res.ok else (res.error or "Health check failed"),
        }
