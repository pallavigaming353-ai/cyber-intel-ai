"""SSRF-hardened outbound HTTP helper (NEW-04).

Guarantees enforced on EVERY hop (initial hop=0 AND every redirect hop):
- Allows only http/https schemes and ports 80/443.
- Rejects embedded credentials, localhost, and internal hostname suffixes.
- Resolves ALL A/AAAA DNS records once per hop and blocks private, loopback,
  link-local, CGNAT, multicast, reserved, unspecified, and IPv4-mapped non-public IPs.
- Connects directly to the validated pinned IP with explicit Host header and
  TLS SNI extension (`sni_hostname`) to defeat DNS rebinding.
- Disables automatic redirects; manually follows at most `max_redirects` (default 3).
- Strips sensitive/credential headers (Authorization, Cookie, API keys) on ANY
  cross-origin redirect (scheme, hostname, or port change).
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})
ALLOWED_HTTP_PORTS = frozenset({80, 443})
MAX_SAFE_REDIRECTS = 3
DEFAULT_MAX_BYTES = 65536

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-apikey",
        "hibp-api-key",
        "x-otx-api-key",
        "key",
        "x-auth-token",
    }
)

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
    }
)


class SSRFBlockedError(ValueError):
    """Raised when an outbound HTTP target violates SSRF egress policy."""


def is_public_routable_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj in _METADATA_IPS:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False

    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolve_host_ips(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def validate_public_http_url(
    url: str,
    *,
    resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> tuple[str, str, int, str, str]:
    """Validate URL scheme, port, hostname, and ALL resolved A/AAAA IPs.

    Returns `(scheme, host, port, pinned_ip, pinned_url)`.
    """
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_HTTP_SCHEMES:
        raise SSRFBlockedError(
            f"Unsupported URL scheme '{scheme or 'none'}'; only http/https permitted."
        )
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
        raise SSRFBlockedError(
            f"Disallowed port {effective_port}; only ports 80 and 443 are permitted."
        )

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
        (scheme, f"{ip_netloc}{port_suffix}", parsed.path or "/", parsed.params, parsed.query, "")
    )
    return scheme, host, effective_port, pinned_ip, pinned_url


def _strip_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in SENSITIVE_HEADERS}


def safe_outbound_get(
    http_client: httpx.Client,
    url: str,
    *,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 8.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = MAX_SAFE_REDIRECTS,
    dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> tuple[str, Optional[dict[str, Any]], Optional[str]]:
    """Perform SSRF-safe GET pinning ALL hops (including hop 0) and stripping
    credential headers on any cross-origin redirect.
    """
    current_headers: dict[str, str] = {"User-Agent": "CyberIntelAI/P0-SafeFetch"}
    if headers:
        current_headers.update(headers)

    current_url = url
    current_params = params
    initial_origin: tuple[str, str, int] | None = None
    hops = 0

    while True:
        try:
            scheme, host, port, pinned_ip, pinned_url = validate_public_http_url(
                current_url, resolver=dns_resolver
            )
        except SSRFBlockedError as exc:
            return "ssrf_blocked", None, f"SSRF protection blocked request: {exc}"

        current_origin = (scheme, host, port)
        if initial_origin is None:
            initial_origin = current_origin
        elif current_origin != initial_origin:
            # Strip credential/API-key headers on cross-origin redirect
            current_headers = _strip_sensitive_headers(current_headers)

        default_port = 443 if scheme == "https" else 80
        req_headers = dict(current_headers)
        req_headers["Host"] = host if port == default_port else f"{host}:{port}"
        extensions: dict[str, Any] = {}
        if scheme == "https":
            extensions["sni_hostname"] = host.encode("ascii")

        try:
            resp = http_client.get(
                pinned_url,
                params=current_params,
                headers=req_headers,
                timeout=timeout,
                follow_redirects=False,
                extensions=extensions or None,
            )
        except httpx.TimeoutException:
            return "unavailable", None, "Provider request timed out"
        except httpx.HTTPError as exc:
            return "unavailable", None, f"Network error: {exc.__class__.__name__}"

        if resp.status_code in (301, 302, 303, 307, 308):
            if hops >= max_redirects:
                return "ssrf_blocked", None, f"Redirect limit exceeded (max {max_redirects})"
            location = resp.headers.get("location")
            if not location:
                return "unavailable", None, "Redirect response missing Location header"
            current_url = urljoin(current_url, location)
            current_params = None
            hops += 1
            continue

        body_text = (resp.text or "")[:max_bytes]
        return (
            "ok",
            {
                "status_code": resp.status_code,
                "final_url": current_url,
                "pinned_ip": pinned_ip,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "text": body_text,
            },
            None,
        )


def safe_get_json(
    http_client: httpx.Client,
    url: str,
    *,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 10.0,
    max_bytes: int = 524288,
    max_redirects: int = MAX_SAFE_REDIRECTS,
    dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
) -> tuple[str, Optional[dict[str, Any]], Optional[str]]:
    """SSRF-safe JSON GET wrapper returning `(outcome, result_dict, error_detail)`.

    `outcome` is one of: `ok`, `not_found`, `rate_limited`, `auth_error`,
    `ssrf_blocked`, `unavailable`, `invalid_json`.
    """
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    outcome, payload, err = safe_outbound_get(
        http_client,
        url,
        params=params,
        headers=req_headers,
        timeout=timeout,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        dns_resolver=dns_resolver,
    )
    if outcome != "ok" or payload is None:
        return outcome, None, err

    status_code = int(payload["status_code"])
    if status_code == 404:
        return "not_found", payload, None
    if status_code == 429:
        return "rate_limited", payload, "Upstream provider rate limit reached (HTTP 429)"
    if status_code in (401, 403):
        if payload["headers"].get("x-ratelimit-remaining") == "0":
            return "rate_limited", payload, "Upstream provider rate limit exhausted"
        return "auth_error", payload, f"Upstream access restricted or unauthorized (HTTP {status_code})"
    if status_code >= 500:
        return "unavailable", payload, f"Upstream server error (HTTP {status_code})"
    if status_code >= 400:
        return "unavailable", payload, f"Upstream client error (HTTP {status_code})"

    import json as _json

    try:
        parsed = _json.loads(payload["text"] or "null")
    except ValueError:
        return "invalid_json", payload, "Upstream returned invalid JSON response"

    payload["json"] = parsed
    return "ok", payload, None

