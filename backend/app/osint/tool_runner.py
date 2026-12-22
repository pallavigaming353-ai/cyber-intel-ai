"""Controlled, allowlisted CLI tool execution service.

Security invariants:
- Allowlisted executable registry ONLY (no arbitrary command execution).
- Strict argument validation; `shell=False` always.
- Hard timeout, cancellation polling, output byte cap, safe TemporaryDirectory.
- Tool version detection & health check.
- Never runs as root (logs warning if uid == 0) and never logs secret env vars.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger(__name__)

_SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9._:/@+\-=%]+$")


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    binary: str
    version_args: tuple[str, ...]
    license: str
    maintainer_status: str
    docs_url: str


ALLOWLISTED_TOOLS: dict[str, ToolSpec] = {
    "subfinder": ToolSpec(
        tool_id="subfinder",
        binary="subfinder",
        version_args=("-version",),
        license="MIT",
        maintainer_status="active (ProjectDiscovery)",
        docs_url="https://github.com/projectdiscovery/subfinder",
    ),
    "dnsx": ToolSpec(
        tool_id="dnsx",
        binary="dnsx",
        version_args=("-version",),
        license="MIT",
        maintainer_status="active (ProjectDiscovery)",
        docs_url="https://github.com/projectdiscovery/dnsx",
    ),
    "amass": ToolSpec(
        tool_id="amass",
        binary="amass",
        version_args=("-version",),
        license="Apache-2.0",
        maintainer_status="active (OWASP)",
        docs_url="https://github.com/owasp-amass/amass",
    ),
    "maigret": ToolSpec(
        tool_id="maigret",
        binary="maigret",
        version_args=("--version",),
        license="MIT",
        maintainer_status="active",
        docs_url="https://github.com/soxoj/maigret",
    ),
    "sherlock": ToolSpec(
        tool_id="sherlock",
        binary="sherlock",
        version_args=("--version",),
        license="MIT",
        maintainer_status="active",
        docs_url="https://github.com/sherlock-project/sherlock",
    ),
    "theharvester": ToolSpec(
        tool_id="theharvester",
        binary="theHarvester",
        version_args=("-h",),
        license="GPL-2.0",
        maintainer_status="active (verify GPL compatibility before bundling)",
        docs_url="https://github.com/laramies/theHarvester",
    ),
}

# Minimal safe environment passed to child processes (strips all API keys / JWT secrets).
_SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT")


def _safe_child_env(tmpdir: str) -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env["TMPDIR"] = tmpdir
    env["NO_COLOR"] = "1"
    return env


@dataclass
class ToolExecutionResult:
    tool_id: str
    ok: bool
    returncode: Optional[int]
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False
    error: Optional[str] = None


class ControlledToolRunner:
    """Executes only allowlisted external OSINT CLI binaries safely."""

    def __init__(self, default_timeout: float = 45.0, max_output_bytes: int = 524288) -> None:
        self.default_timeout = default_timeout
        self.max_output_bytes = max_output_bytes

    def resolve_binary(self, tool_id: str) -> Optional[str]:
        spec = ALLOWLISTED_TOOLS.get(tool_id)
        if not spec:
            return None
        return shutil.which(spec.binary)

    def detect_version(self, tool_id: str) -> Optional[str]:
        spec = ALLOWLISTED_TOOLS.get(tool_id)
        binary_path = self.resolve_binary(tool_id)
        if not spec or not binary_path:
            return None
        try:
            proc = subprocess.run(
                [binary_path, *spec.version_args],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5.0,
                env=_safe_child_env(tempfile.gettempdir()),
            )
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            return combined.splitlines()[0][:120] if combined else "installed"
        except Exception:
            return "installed (version check unavailable)"

    def health_all(self) -> list[dict[str, Any]]:
        results = []
        for tool_id, spec in ALLOWLISTED_TOOLS.items():
            path = self.resolve_binary(tool_id)
            results.append(
                {
                    "tool_id": tool_id,
                    "binary": spec.binary,
                    "installed": bool(path),
                    "version": self.detect_version(tool_id) if path else "",
                    "license": spec.license,
                    "maintainer_status": spec.maintainer_status,
                    "docs_url": spec.docs_url,
                }
            )
        return results

    def run(
        self,
        tool_id: str,
        args: list[str],
        *,
        timeout: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> ToolExecutionResult:
        if tool_id not in ALLOWLISTED_TOOLS:
            raise ValueError(f"Tool '{tool_id}' is not in the allowlisted executable registry.")

        binary_path = self.resolve_binary(tool_id)
        if not binary_path:
            return ToolExecutionResult(
                tool_id=tool_id,
                ok=False,
                returncode=None,
                stdout="",
                stderr="",
                duration_ms=0,
                error=f"Executable '{ALLOWLISTED_TOOLS[tool_id].binary}' is not installed on host.",
            )

        for arg in args:
            if not isinstance(arg, str) or not arg or not _SAFE_ARG_RE.match(arg):
                raise ValueError(f"Rejected unsafe CLI argument for tool '{tool_id}'.")

        if hasattr(os, "geteuid") and os.geteuid() == 0:
            logger.warning("Running OSINT tool '%s' as root is discouraged.", tool_id)

        eff_timeout = float(timeout or self.default_timeout)
        started = time.monotonic()

        with tempfile.TemporaryDirectory(prefix=f"cia_{tool_id}_") as tmpdir:
            proc = subprocess.Popen(
                [binary_path, *args],
                shell=False,
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_safe_child_env(tmpdir),
            )
            timed_out = False
            cancelled = False
            deadline = started + eff_timeout

            while proc.poll() is None:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    proc.kill()
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    proc.kill()
                    break
                time.sleep(0.1)

            raw_out, raw_err = proc.communicate()
            duration_ms = int((time.monotonic() - started) * 1000)
            truncated = len(raw_out) > self.max_output_bytes or len(raw_err) > self.max_output_bytes
            stdout = raw_out[: self.max_output_bytes].decode("utf-8", errors="replace")
            stderr = raw_err[: self.max_output_bytes].decode("utf-8", errors="replace")

            return ToolExecutionResult(
                tool_id=tool_id,
                ok=(proc.returncode == 0 and not timed_out and not cancelled),
                returncode=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                duration_ms=duration_ms,
                timed_out=timed_out,
                cancelled=cancelled,
                truncated=truncated,
                error=(
                    "Tool execution cancelled"
                    if cancelled
                    else f"Tool timed out after {eff_timeout:.1f}s"
                    if timed_out
                    else None
                    if proc.returncode == 0
                    else f"Exited with code {proc.returncode}"
                ),
            )
