"""Isolated Linux Worker Service for Priority 1 Security Tools (Subfinder, BBOT, Nuclei).

Runs on a separate Linux worker host / container network — NEVER inside the Render web API.
Security hardening:
  - Requires valid HMAC-SHA256 signature (`X-CIA-Timestamp`, `X-CIA-Nonce`, `X-CIA-Signature`)
    using `WORKER_SHARED_SECRET` with 300s timestamp window and single-use nonce replay cache.
  - Executes CLI tools strictly with `shell=False` and hard timeouts.
  - Independently validates targets against CLI flag injection (leading `-`), shell metacharacters,
    malformed hosts/URLs, and private/loopback/link-local/metadata IPv4/IPv6 destinations.
  - Enforces passive-only flags for Subfinder & BBOT.
  - Enforces `-lna` (`-restrict-local-network-access`), explicit `authorisation_id`,
    and server-side template allowlist for Nuclei.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, status

WORKER_SECRET = os.getenv("WORKER_SHARED_SECRET", "")
WORKER_ROLE = os.getenv("WORKER_ROLE", "all").lower()
ALLOWED_NUCLEI_TEMPLATES = {
    t.strip()
    for t in os.getenv(
        "ACTIVE_SCAN_APPROVED_TEMPLATES",
        "http/technologies,http/misconfiguration,ssl,dns",
    ).split(",")
    if t.strip()
}

REPLAY_WINDOW_SECONDS = 300
MAX_NONCE_CACHE = 4096
_NONCE_LOCK = threading.Lock()
_SEEN_NONCES: dict[str, float] = {}

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_FORBIDDEN_CHARS = set(" \t\r\n;|&$`\'\"<>()[]{}\\")

app = FastAPI(title="CYBER INTEL AI — Isolated Tool Worker", version="0.4.1")


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _resolve_ips(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _validate_public_domain(
    raw_domain: str,
    *,
    resolver: Optional[Callable[[str], list[str]]] = None,
) -> str:
    domain = (raw_domain or "").strip().lower().rstrip(".")
    if (
        not domain
        or domain.startswith("-")
        or any(ch in _FORBIDDEN_CHARS for ch in domain)
        or domain in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
        or domain.endswith((".local", ".internal", ".localhost", ".arpa"))
        or not _DOMAIN_RE.match(domain)
    ):
        raise HTTPException(status_code=400, detail="Invalid or disallowed domain target.")
    res_fn = resolver or _resolve_ips
    try:
        ips = res_fn(domain)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Target domain DNS resolution failed: {exc}") from exc
    if not ips or any(not _is_public_ip(ip) for ip in ips):
        raise HTTPException(status_code=403, detail="Target domain resolves to private/internal IP address.")
    return domain


def _validate_worker_target(
    raw_target: str,
    *,
    allow_url: bool = True,
    resolver: Optional[Callable[[str], list[str]]] = None,
) -> str:
    target = (raw_target or "").strip()
    if (
        not target
        or target.startswith("-")
        or len(target) > 512
        or any(ch in _FORBIDDEN_CHARS for ch in target)
    ):
        raise HTTPException(status_code=400, detail="Invalid or unsafe worker target argument.")

    # URL target
    if "://" in target:
        if not allow_url:
            raise HTTPException(status_code=400, detail="URL target not permitted for this worker endpoint.")
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise HTTPException(status_code=400, detail="Only http/https URLs with valid host are allowed.")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in (80, 443):
            raise HTTPException(status_code=403, detail="Only ports 80 and 443 are permitted.")
        host = parsed.hostname.lower().rstrip(".")
        try:
            ipaddress.ip_address(host)
            if not _is_public_ip(host):
                raise HTTPException(status_code=403, detail="Private/internal IP URL blocked.")
        except ValueError:
            _validate_public_domain(host, resolver=resolver)
        return target

    # Literal IP target
    try:
        ipaddress.ip_address(target)
        if not _is_public_ip(target):
            raise HTTPException(status_code=403, detail="Private/internal IP target blocked.")
        return target
    except ValueError:
        pass

    # Domain target
    return _validate_public_domain(target, resolver=resolver)


def _check_and_record_nonce(nonce: str, now: float) -> None:
    with _NONCE_LOCK:
        expired = [k for k, ts in _SEEN_NONCES.items() if now - ts > REPLAY_WINDOW_SECONDS]
        for k in expired:
            _SEEN_NONCES.pop(k, None)
        if nonce in _SEEN_NONCES:
            raise HTTPException(status_code=401, detail="Replayed worker request nonce rejected.")
        if len(_SEEN_NONCES) >= MAX_NONCE_CACHE:
            oldest = sorted(_SEEN_NONCES.items(), key=lambda kv: kv[1])[: MAX_NONCE_CACHE // 4]
            for k, _ in oldest:
                _SEEN_NONCES.pop(k, None)
        _SEEN_NONCES[nonce] = now


async def _verify_signed_request(request: Request) -> dict[str, Any]:
    body = await request.body()
    secret = os.getenv("WORKER_SHARED_SECRET", "") or WORKER_SECRET
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="WORKER_SHARED_SECRET is not configured on worker host.",
        )
    ts = request.headers.get("x-cia-timestamp", "")
    nonce = request.headers.get("x-cia-nonce", "")
    sig = request.headers.get("x-cia-signature", "")
    try:
        ts_int = int(ts)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid timestamp header.") from exc
    now = time.time()
    if abs(int(now) - ts_int) > REPLAY_WINDOW_SECONDS:
        raise HTTPException(status_code=401, detail="Signed request timestamp expired.")
    if not nonce or not _NONCE_RE.match(nonce):
        raise HTTPException(status_code=401, detail="Missing or invalid worker request nonce.")

    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.{nonce}.".encode("ascii") + body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=401, detail="Invalid worker HMAC signature.")

    _check_and_record_nonce(nonce, now)

    try:
        return json.loads(body.decode("utf-8") or "{}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Malformed JSON body.") from exc


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "worker_role": WORKER_ROLE,
        "binaries": {
            "subfinder": bool(shutil.which("subfinder")),
            "bbot": bool(shutil.which("bbot")),
            "nuclei": bool(shutil.which("nuclei")),
        },
    }


@app.post("/v1/subfinder/enumerate")
async def run_subfinder(request: Request) -> dict[str, Any]:
    payload = await _verify_signed_request(request)
    domain = _validate_public_domain(str(payload.get("domain") or ""))
    timeout = min(max(1, int(payload.get("timeout_seconds") or 30)), 60)
    if not shutil.which("subfinder"):
        raise HTTPException(status_code=503, detail="subfinder binary not installed in worker container.")

    proc = subprocess.run(
        ["subfinder", "-d", domain, "-silent", "-json", "-all"],
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        check=False,
    )
    subdomains: list[dict[str, Any]] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            subdomains.append(
                {
                    "host": obj.get("host"),
                    "sources": obj.get("sources") or ([obj.get("source")] if obj.get("source") else ["subfinder"]),
                }
            )
        except ValueError:
            subdomains.append({"host": line, "sources": ["subfinder"]})
    return {"domain": domain, "subdomains": subdomains}


@app.post("/v1/bbot/scan")
async def run_bbot(request: Request) -> dict[str, Any]:
    payload = await _verify_signed_request(request)
    target = _validate_worker_target(str(payload.get("target") or ""), allow_url=True)
    timeout = min(max(1, int(payload.get("timeout_seconds") or 45)), 90)
    if not shutil.which("bbot"):
        raise HTTPException(status_code=503, detail="bbot binary not installed in worker container.")

    proc = subprocess.run(
        ["bbot", "-t", target, "-f", "passive", "safe", "-om", "json", "--yes", "--silent"],
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        check=False,
    )
    events: list[dict[str, Any]] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    return {"target": target, "events": events}


@app.post("/v1/nuclei/assess")
async def run_nuclei(request: Request) -> dict[str, Any]:
    payload = await _verify_signed_request(request)
    target = _validate_worker_target(str(payload.get("target") or ""), allow_url=True)
    auth_id = str(payload.get("authorisation_id") or "").strip()
    templates = [str(t).strip() for t in (payload.get("templates") or []) if str(t).strip()]
    timeout = min(max(1, int(payload.get("timeout_seconds") or 45)), 90)

    if not auth_id:
        raise HTTPException(status_code=403, detail="Missing authorisation_id for active assessment.")
    disallowed = [t for t in templates if t.startswith("-") or t not in ALLOWED_NUCLEI_TEMPLATES]
    if not templates or disallowed:
        raise HTTPException(status_code=403, detail=f"Disallowed Nuclei templates: {disallowed}")
    if not shutil.which("nuclei"):
        raise HTTPException(status_code=503, detail="nuclei binary not installed in worker container.")

    cmd = [
        "nuclei",
        "-u",
        target,
        "-jsonl",
        "-silent",
        "-lna",  # Strictly restrict local/private network access (SSRF defense-in-depth)
        "-disable-unsigned-templates",
        "-tags",
        ",".join(templates),
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        check=False,
    )
    findings: list[dict[str, Any]] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except ValueError:
            continue
    return {"target": target, "authorisation_id": auth_id, "findings": findings}
