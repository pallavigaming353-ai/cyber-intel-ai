"""Tamper-evident append-only audit logging with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from app.database import Database, utc_now_iso

GENESIS_HASH = "0" * 64
# Fixed 64-bit signed advisory lock key serializing PostgreSQL audit chain appends
# across concurrent transactions and PgBouncer transaction-pooled connections.
AUDIT_CHAIN_ADVISORY_LOCK_KEY = 682745190312456789


def normalize_audit_timestamp(value: Any) -> str:
    """Canonicalize an audit timestamp to UTC ISO-8601 string matching utc_now_iso().

    SQLite stores timestamps as TEXT strings, whereas PostgreSQL TIMESTAMPTZ columns
    are deserialized by psycopg v3 into timezone-aware ``datetime`` objects.
    Normalizing ``datetime`` values to UTC ISO-8601 reproduces the exact string hashed
    at insertion time without stripping sub-second precision (so any timestamp
    tampering is still detected).
    """
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return str(value)


def _compute_entry_hash(
    *,
    event_id: str,
    timestamp: str,
    actor_user_id: Optional[str],
    actor_officer_id: Optional[str],
    actor_role: Optional[str],
    action: str,
    severity: str,
    target_type: Optional[str],
    target_id: Optional[str],
    ip_address: Optional[str],
    details_json: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "timestamp": normalize_audit_timestamp(timestamp),
            "actor_user_id": actor_user_id,
            "actor_officer_id": actor_officer_id,
            "actor_role": actor_role,
            "action": action,
            "severity": severity,
            "target_type": target_type,
            "target_id": target_id,
            "ip_address": ip_address,
            "details_json": details_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    conn: Any,
    *,
    action: str,
    actor_user_id: Optional[str] = None,
    actor_officer_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    severity: str = "info",
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> str:
    """Append a hash-chained audit record inside the caller's transaction.

    On PostgreSQL, acquires a transaction-scoped advisory lock before reading the
    latest ``entry_hash`` so concurrent transactions cannot fork the SHA-256 chain.
    The lock is re-entrant within the same transaction and automatically released
    on COMMIT or ROLLBACK.
    """
    if getattr(conn, "dialect", "sqlite") == "postgresql":
        conn.execute(
            "SELECT pg_advisory_xact_lock(?)",
            (AUDIT_CHAIN_ADVISORY_LOCK_KEY,),
        )

    last_row = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    prev_hash = str(last_row["entry_hash"]) if last_row else GENESIS_HASH

    event_id = str(uuid.uuid4())
    timestamp = utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    entry_hash = _compute_entry_hash(
        event_id=event_id,
        timestamp=timestamp,
        actor_user_id=actor_user_id,
        actor_officer_id=actor_officer_id,
        actor_role=actor_role,
        action=action,
        severity=severity,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details_json=details_json,
        prev_hash=prev_hash,
    )

    conn.execute(
        """
        INSERT INTO audit_logs (
            event_id, timestamp, actor_user_id, actor_officer_id, actor_role,
            action, severity, target_type, target_id, ip_address,
            details_json, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            timestamp,
            actor_user_id,
            actor_officer_id,
            actor_role,
            action,
            severity,
            target_type,
            target_id,
            ip_address,
            details_json,
            prev_hash,
            entry_hash,
        ),
    )
    return event_id


def verify_audit_chain(db: Database) -> dict[str, Any]:
    """Recompute the entire SHA-256 hash chain to verify audit log integrity."""
    with db.connection() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()

    expected_prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_seq": int(row["seq"]),
                "detail": f"Broken prev_hash link at seq={row['seq']}",
            }
        recomputed = _compute_entry_hash(
            event_id=row["event_id"],
            timestamp=normalize_audit_timestamp(row["timestamp"]),
            actor_user_id=row["actor_user_id"],
            actor_officer_id=row["actor_officer_id"],
            actor_role=row["actor_role"],
            action=row["action"],
            severity=row["severity"],
            target_type=row["target_type"],
            target_id=row["target_id"],
            ip_address=row["ip_address"],
            details_json=row["details_json"],
            prev_hash=row["prev_hash"],
        )
        if recomputed != row["entry_hash"]:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_seq": int(row["seq"]),
                "detail": f"Hash mismatch (tampering detected) at seq={row['seq']}",
            }
        expected_prev = row["entry_hash"]

    return {
        "valid": True,
        "total_entries": len(rows),
        "broken_at_seq": None,
        "detail": "All audit log entries verified intact.",
    }
