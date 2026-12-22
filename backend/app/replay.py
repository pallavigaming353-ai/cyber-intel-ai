"""Cross-process / distributed nonce replay protection for worker RPC (NEW-03).

Replaces in-memory per-process nonce dicts (which are bypassed under uvicorn
`--workers > 1` or multiple replicas) with atomic database uniqueness checks in
`request_nonces` (compatible with SQLite WAL across OS processes and PostgreSQL).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from typing import Any

from app.database import Database

REPLAY_WINDOW_SECONDS = 300
_NONCE_RE = re.compile(r"^[A-Za-z0-9_\-]{16,128}$")


class ReplayRejectedError(ValueError):
    """Raised when a signed request fails timestamp, signature, or nonce uniqueness checks."""


def build_worker_signature_headers(
    *,
    shared_secret: str,
    body: bytes,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Generate signed HMAC-SHA256 headers matching `timestamp.nonce.body`."""
    if not shared_secret:
        raise ValueError("shared_secret is required")
    ts = str(int(time.time()) if timestamp is None else int(timestamp))
    use_nonce = nonce or secrets.token_urlsafe(24)
    if not _NONCE_RE.match(use_nonce):
        raise ValueError("Invalid nonce format")
    sig = hmac.new(
        shared_secret.encode("utf-8"),
        f"{ts}.{use_nonce}.".encode("ascii") + body,
        hashlib.sha256,
    ).hexdigest()
    return {
        "X-CIA-Service": "cyber-intel-api",
        "X-CIA-Timestamp": ts,
        "X-CIA-Nonce": use_nonce,
        "X-CIA-Signature": sig,
    }


class NonceReplayGuard:
    """Atomic DB-backed nonce replay cache safe across multiple OS processes/workers."""

    def __init__(self, db: Database, replay_window_seconds: int = REPLAY_WINDOW_SECONDS) -> None:
        self.db = db
        self.replay_window_seconds = replay_window_seconds

    def check_and_record(
        self, *, nonce: str, scope: str = "worker", now: float | None = None
    ) -> None:
        if not nonce or not _NONCE_RE.match(nonce):
            raise ReplayRejectedError("Missing or invalid request nonce.")
        ts_now = int(time.time() if now is None else now)
        expires_at = ts_now + self.replay_window_seconds + 60

        try:
            with self.db.connection() as conn:
                # Best-effort TTL pruning of expired nonces
                conn.execute("DELETE FROM request_nonces WHERE expires_at < ?", (ts_now,))
                conn.execute(
                    """
                    INSERT INTO request_nonces (nonce, scope, created_at, expires_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (nonce, scope, ts_now, expires_at),
                )
        except sqlite3.IntegrityError as exc:
            raise ReplayRejectedError("Replayed request nonce rejected.") from exc
        except Exception as exc:
            # Handle psycopg UniqueViolation without importing psycopg unconditionally
            if exc.__class__.__name__ == "UniqueViolation":
                raise ReplayRejectedError("Replayed request nonce rejected.") from exc
            raise

    def verify_signed_request(
        self,
        *,
        shared_secret: str,
        timestamp_header: str,
        nonce_header: str,
        signature_header: str,
        body: bytes,
        scope: str = "worker",
        now: float | None = None,
    ) -> None:
        if not shared_secret:
            raise ReplayRejectedError("Worker shared secret is not configured.")
        try:
            ts_int = int(timestamp_header)
        except (TypeError, ValueError) as exc:
            raise ReplayRejectedError("Invalid timestamp header.") from exc

        ts_now = int(time.time() if now is None else now)
        if abs(ts_now - ts_int) > self.replay_window_seconds:
            raise ReplayRejectedError("Signed request timestamp expired.")
        if not nonce_header or not _NONCE_RE.match(nonce_header):
            raise ReplayRejectedError("Missing or invalid request nonce.")

        expected = hmac.new(
            shared_secret.encode("utf-8"),
            f"{ts_int}.{nonce_header}.".encode("ascii") + body,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, signature_header or ""):
            raise ReplayRejectedError("Invalid HMAC signature.")

        self.check_and_record(nonce=nonce_header, scope=scope, now=ts_now)
