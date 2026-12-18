"""Isolated Linux Worker Service for Priority 1 Security Tools (Subfinder, BBOT, Nuclei).

Runs on a separate Linux worker host / container network — NEVER inside the Render web API.
Security hardening:
  - Requires valid HMAC-SHA256 signature (`X-CIA-Timestamp`, `X-CIA-Signature`) using
    `WORKER_SHARED_SECRET` with 300s replay window.
  - Executes CLI tools strictly with `shell=False` and hard timeouts.
  - Enforces passive-only flags for Subfinder & BBOT.
  - Enforces `-lna` (`-restrict-local-network-access`), explicit `authorisation_id`,
    and server-side template allowlist for Nuclei.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import time
from typing import Any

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

app = FastAPI(title="CYBER INTEL AI — Isolated Tool Worker", version="0.4.0")


async def _verify_signed_request(request: Request) -> dict[str, Any]:
    body = await request.body()
    if not WORKER_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="WORKER_SHARED_SECRET is not configured on worker host.",
        )
    ts = request.headers.get("x-cia-timestamp", "")
    sig = request.headers.get("x-cia-signature", "")
    try:
        ts_int = int(ts)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid timestamp header.") from exc
    if abs(int(time.time()) - ts_int) > 300:
        raise HTTPException(status_code=401, detail="Signed request timestamp expired.")
    expected = hmac.new(
        WORKER_SECRET.encode("utf-8"),
        ts.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=401, detail="Invalid worker HMAC signature.")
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
    domain = str(payload.get("domain") or "").strip().lower()
    timeout = min(int(payload.get("timeout_seconds") or 30), 60)
    if not domain or any(ch in domain for ch in " ;|&$`\n\r"):
        raise HTTPException(status_code=400, detail="Invalid domain argument.")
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
    target = str(payload.get("target") or "").strip()
    timeout = min(int(payload.get("timeout_seconds") or 45), 90)
    if not target or any(ch in target for ch in " ;|&$`\n\r"):
        raise HTTPException(status_code=400, detail="Invalid BBOT target.")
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
    target = str(payload.get("target") or "").strip()
    auth_id = str(payload.get("authorisation_id") or "").strip()
    templates = [str(t).strip() for t in (payload.get("templates") or []) if str(t).strip()]
    timeout = min(int(payload.get("timeout_seconds") or 45), 90)

    if not auth_id:
        raise HTTPException(status_code=403, detail="Missing authorisation_id for active assessment.")
    if not target or any(ch in target for ch in " ;|&$`\n\r"):
        raise HTTPException(status_code=400, detail="Invalid Nuclei target.")
    disallowed = [t for t in templates if t not in ALLOWED_NUCLEI_TEMPLATES]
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
