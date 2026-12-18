"""Base OSINT adapter contract and resilient HTTP fetch helpers.

Guarantees:
- Never fabricates intelligence results.
- Strictly distinguishes `found`, `not_found` (negative finding), `unavailable`
  (provider outage/timeout/invalid response), `rate_limited`, and `not_configured`.
- Every finding carries `source_name`, `source_url`, UTC `collected_at`,
  integrity metadata (`evidence_sha256`), classification (`verified_fact` |
  `indicator` | `hypothesis`), reliability tier, match reasoning, and
  false-positive controls.
- Enforces strict SSRF protection (HTTP/HTTPS only, ports 80/443 only, full A/AAAA
  DNS resolution validation, pinned-IP connection to prevent DNS rebinding, and
  manual redirect handling with max 3 hops and full revalidation before every hop).
"""

from __future__ import annotations

import ipaddress
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from app.config import Settings
from app.database import utc_now_iso
from app.models import DataStatus

ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})
ALLOWED_HTTP_PORTS = frozenset({80, 443})
MAX_SAFE_REDIRECTS = 3
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
LINK_LOCAL_V4_NETWORK = ipaddress.ip_network("169.254.0.0/16")
LINK_LOCAL_V6_NETWORK = ipaddress.ip_network("fe80::/10")
ULA_V6_NETWORK = ipaddress.ip_network("fc00::/7")


class SSRFBlockedError(ValueError):
    """Raised when a target URL or redirect destination fails SSRF safety checks."""


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True ONLY if `ip_str` is a globally routable public IPv4 or IPv6 address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_public_routable_ip(str(ip_obj.ipv4_mapped))

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in CGNAT_NETWORK or ip_obj in LINK_LOCAL_V4_NETWORK:
            return False
    else:
        if ip_obj in LINK_LOCAL_V6_NETWORK or ip_obj in ULA_V6_NETWORK:
            return False

    return True


def resolve_host_ips(host: str, port: int) -> list[str]:
    """Resolve all A and AAAA DNS records for `host`."""
    infos = socket.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.add(addr)
            ips.append(addr)
    return ips


def validate_public_http_url(
    url: str,
    *,
    resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> tuple[str, str, int, str, str]:
    """Validate URL scheme, port, hostname, and ALL resolved A/AAAA IPs.

    Returns `(scheme, host, port, pinned_ip, pinned_url)` where `pinned_url`
    targets the validated IP directly so connection establishment cannot be
    bypassed by a second DNS resolution (DNS rebinding).
    """
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_HTTP_SCHEMES:
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme or 'none'}'; only http/https permitted.")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not permitted.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if (
        not host
        or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
        or host.endswith((".local", ".internal", ".localhost", ".arpa"))
    ):
        raise SSRFBlockedError(f"Blocked internal/local hostname '{host or 'empty'}'.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError("Invalid URL port.") from exc

    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if effective_port not in ALLOWED_HTTP_PORTS:
        raise SSRFBlockedError(f"Disallowed port {effective_port}; only ports 80 and 443 are permitted.")

    # Resolve literal IP or all A/AAAA records
    try:
        literal_ip = ipaddress.ip_address(host)
        resolved_ips = [str(literal_ip)]
    except ValueError:
        dns_fn = resolver or resolve_host_ips
        try:
            resolved_ips = dns_fn(host, effective_port)
        except OSError as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{host}': {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"No DNS A/AAAA records resolved for '{host}'.")

    for ip_str in resolved_ips:
        if not is_public_routable_ip(ip_str):
            raise SSRFBlockedError(
                f"Destination '{host}' resolved to non-public/blocked IP '{ip_str}'."
            )

    pinned_ip = resolved_ips[0]
    ip_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if scheme == "https" else 80
    port_suffix = "" if effective_port == default_port else f":{effective_port}"
    pinned_url = urlunparse(
        (
            scheme,
            f"{ip_netloc}{port_suffix}",
            parsed.path or "/",
            parsed.params,
            parsed.query,
            "",
        )
    )
    return scheme, host, effective_port, pinned_ip, pinned_url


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
    evidence_sha256: str = ""
    evidence_classification: str = "indicator"  # verified_fact | indicator | hypothesis
    source_reliability: str = "D_unverified_open"
    match_reasoning: str = ""
    false_positive_warnings: list[str] = field(default_factory=list)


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
    max_redirects: int = MAX_SAFE_REDIRECTS,
    dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> tuple[str, Any, Optional[str]]:
    """Perform a resilient HTTP GET returning `(outcome, payload, error_detail)`.

    Disables automatic redirects and manually follows at most `max_redirects`,
    revalidating every redirect target with `validate_public_http_url()`.
    """
    base_headers = {"User-Agent": "CyberIntelAI-OSINT/0.3 (Authorised-Lawful-OSINT)"}
    if headers:
        base_headers.update(headers)

    current_url = url
    current_params = params
    hops = 0

    while True:
        req_headers = dict(base_headers)
        request_url = current_url
        extensions: dict[str, Any] = {}

        if hops > 0:
            try:
                scheme, host, port, _pinned_ip, pinned_url = validate_public_http_url(
                    current_url, resolver=dns_resolver
                )
            except SSRFBlockedError as exc:
                return "unavailable", None, f"SSRF protection blocked redirect: {exc}"
            default_port = 443 if scheme == "https" else 80
            req_headers["Host"] = host if port == default_port else f"{host}:{port}"
            request_url = pinned_url
            if scheme == "https":
                extensions["sni_hostname"] = host.encode("ascii")

        try:
            resp = http_client.get(
                request_url,
                params=current_params,
                headers=req_headers,
                timeout=timeout,
                follow_redirects=False,
                extensions=extensions or None,
            )
        except httpx.TimeoutException:
            return "unavailable", None, "Provider request timed out"
        except httpx.HTTPError as exc:
            return "unavailable", None, f"Network/provider error: {exc.__class__.__name__}"

        if resp.status_code in (301, 302, 303, 307, 308):
            if hops >= max_redirects:
                return "unavailable", None, f"Redirect limit exceeded (max {max_redirects})"
            location = resp.headers.get("location")
            if not location:
                return "unavailable", None, "Redirect response missing Location header"
            current_url = urljoin(current_url, location)
            current_params = None
            hops += 1
            continue
        break

    if resp.status_code == 404:
        return "not_found", None, None
    if resp.status_code == 429:
        return "rate_limited", None, "Upstream provider rate limit reached"
    if resp.status_code in (401, 403):
        if resp.headers.get("x-ratelimit-remaining") == "0":
            return "rate_limited", None, "Upstream provider rate limit reached (HTTP 403)"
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


def safe_get_text(
    http_client: httpx.Client,
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 8.0,
    max_bytes: int = 65536,
    max_redirects: int = MAX_SAFE_REDIRECTS,
    dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> tuple[str, Optional[dict[str, Any]], Optional[str]]:
    """Perform an SSRF-hardened HTTP GET for public web metadata.

    - Validates scheme (http/https), port (80/443), hostname, and ALL A/AAAA DNS
      records before every request and every redirect hop.
    - Connects directly to the validated pinned IP with explicit `Host` header and
      TLS `sni_hostname` extension so DNS rebinding cannot replace the target IP.
    - Disables automatic redirects and processes at most `max_redirects` (default 3).
    """
    base_headers = {"User-Agent": "CyberIntelAI-OSINT/0.3 (Authorised-Lawful-OSINT)"}
    if headers:
        base_headers.update(headers)

    current_url = url
    hops = 0

    while True:
        try:
            scheme, host, port, _pinned_ip, pinned_url = validate_public_http_url(
                current_url, resolver=dns_resolver
            )
        except SSRFBlockedError as exc:
            return "ssrf_blocked", None, f"SSRF protection blocked request: {exc}"

        default_port = 443 if scheme == "https" else 80
        req_headers = dict(base_headers)
        req_headers["Host"] = host if port == default_port else f"{host}:{port}"
        extensions: dict[str, Any] = {}
        if scheme == "https":
            extensions["sni_hostname"] = host.encode("ascii")

        try:
            resp = http_client.get(
                pinned_url,
                headers=req_headers,
                timeout=timeout,
                follow_redirects=False,
                extensions=extensions or None,
            )
        except httpx.TimeoutException:
            return "unavailable", None, "Provider request timed out"
        except httpx.HTTPError as exc:
            return "unavailable", None, f"Network/provider error: {exc.__class__.__name__}"

        if resp.status_code in (301, 302, 303, 307, 308):
            if hops >= max_redirects:
                return "ssrf_blocked", None, f"Redirect limit exceeded (max {max_redirects})"
            location = resp.headers.get("location")
            if not location:
                return "unavailable", None, "Redirect response missing Location header"
            current_url = urljoin(current_url, location)
            hops += 1
            continue
        break

    if resp.status_code == 404:
        return "not_found", {"status_code": 404, "final_url": current_url}, None
    if resp.status_code == 429:
        return "rate_limited", None, "Upstream server rate limit reached"
    if resp.status_code in (401, 403):
        return "unavailable", None, f"Public access restricted (HTTP {resp.status_code})"
    if resp.status_code >= 500:
        return "unavailable", None, f"Upstream server error (HTTP {resp.status_code})"

    body_text = (resp.text or "")[:max_bytes]
    return (
        "ok",
        {
            "status_code": resp.status_code,
            "final_url": current_url,
            "headers": {k.lower(): v for k, v in resp.headers.items()},
            "text": body_text,
        },
        None,
    )


def status_from_outcome(outcome: str) -> DataStatus:
    if outcome == "ok":
        return DataStatus.FOUND
    if outcome == "not_found":
        return DataStatus.NOT_FOUND
    if outcome == "rate_limited":
        return DataStatus.RATE_LIMITED
    return DataStatus.UNAVAILABLE
