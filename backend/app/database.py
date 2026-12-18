"""Database initialization, schema triggers, and atomic Officer/Case ID generation.

Uses SQLite for local development and automated testing, mirroring the exact
constraints and triggers defined in migrations/001_phase1_foundation.sql and
migrations/002_phase2_phase3_osint_and_monitoring.sql for PostgreSQL.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from app.config import Settings
from app.models import AccountStatus, ApprovalStatus, ROLE_DEFAULT_PERMISSIONS, Role
from app.security import hash_password


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


SQLITE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS officer_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS case_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS officers (
    id TEXT PRIMARY KEY,
    officer_id TEXT UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone TEXT,
    phone_verified INTEGER NOT NULL DEFAULT 0,
    password_hash TEXT,
    auth_provider TEXT NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'google', 'supabase')),
    external_auth_sub TEXT UNIQUE,
    role TEXT NOT NULL DEFAULT 'investigating_officer' CHECK (
        role IN ('super_admin', 'admin', 'senior_officer', 'investigating_officer', 'auditor')
    ),
    department TEXT NOT NULL DEFAULT 'Unassigned',
    designation TEXT NOT NULL DEFAULT 'Officer',
    jurisdiction TEXT NOT NULL DEFAULT 'Unassigned',
    permissions_json TEXT NOT NULL DEFAULT '[]',
    account_status TEXT NOT NULL DEFAULT 'pending' CHECK (
        account_status IN ('pending', 'approved', 'rejected', 'suspended')
    ),
    approval_status TEXT NOT NULL DEFAULT 'pending' CHECK (
        approval_status IN ('pending', 'approved', 'rejected')
    ),
    approved_by TEXT REFERENCES officers(id),
    approved_at TEXT,
    rejection_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_officers_officer_id ON officers(officer_id);
CREATE INDEX IF NOT EXISTS idx_officers_status ON officers(account_status);
CREATE INDEX IF NOT EXISTS idx_officers_email ON officers(email);

-- Enforce immutability of officer_id once assigned
CREATE TRIGGER IF NOT EXISTS trg_prevent_officer_id_change
BEFORE UPDATE OF officer_id ON officers
WHEN OLD.officer_id IS NOT NULL AND NEW.officer_id IS NOT OLD.officer_id
BEGIN
    SELECT RAISE(ABORT, 'Officer ID is permanent and cannot be modified.');
END;

CREATE TABLE IF NOT EXISTS sessions (
    jti TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES officers(id) ON DELETE CASCADE,
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_by TEXT REFERENCES officers(id),
    revoke_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    actor_user_id TEXT,
    actor_officer_id TEXT,
    actor_role TEXT,
    action TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'security_alert')),
    target_type TEXT,
    target_id TEXT,
    ip_address TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_severity ON audit_logs(severity);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are strictly append-only and cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are strictly append-only and cannot be deleted.');
END;

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL UNIQUE,
    case_reference TEXT NOT NULL,
    title TEXT NOT NULL,
    lawful_purpose TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'closed', 'archived')),
    owner_user_id TEXT NOT NULL REFERENCES officers(id),
    owner_officer_id TEXT NOT NULL,
    shared_with_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investigations_owner ON investigations(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_investigations_case_id ON investigations(case_id);

-- Phase 2 & Phase 3 Tables
CREATE TABLE IF NOT EXISTS osint_runs (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    lawful_purpose TEXT NOT NULL,
    modules_requested_json TEXT NOT NULL DEFAULT '[]',
    sources_consulted_json TEXT NOT NULL DEFAULT '[]',
    findings_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partial', 'failed')),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osint_runs_case ON osint_runs(case_id);
CREATE INDEX IF NOT EXISTS idx_osint_runs_officer ON osint_runs(officer_user_id);
CREATE INDEX IF NOT EXISTS idx_osint_runs_officer_id ON osint_runs(officer_id);

CREATE TABLE IF NOT EXISTS osint_findings (
    finding_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES osint_runs(run_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    officer_id TEXT NOT NULL,
    module TEXT NOT NULL,
    category TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    data_status TEXT NOT NULL CHECK (
        data_status IN ('found', 'not_found', 'unavailable', 'rate_limited', 'not_configured')
    ),
    confidence TEXT NOT NULL DEFAULT 'unverified' CHECK (
        confidence IN ('high', 'medium', 'low', 'informational', 'unverified')
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('unverified', 'verified', 'rejected')
    ),
    summary TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_osint_findings_run ON osint_findings(run_id);
CREATE INDEX IF NOT EXISTS idx_osint_findings_case ON osint_findings(case_id);

CREATE TABLE IF NOT EXISTS export_logs (
    export_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    export_format TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    ip_address TEXT,
    exported_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_export_logs_case ON export_logs(case_id);
CREATE INDEX IF NOT EXISTS idx_export_logs_officer ON export_logs(officer_user_id);
"""


class Database:
    """Thread-safe SQLite database manager with atomic ID generation."""

    def __init__(self, database_url: str, officer_id_prefix: str = "CIA-OFF") -> None:
        self.database_url = database_url
        self.officer_id_prefix = officer_id_prefix
        self._lock = threading.RLock()
        self._db_path = self._resolve_sqlite_path(database_url)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._memory_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._memory_conn = self._open_connection()

    @staticmethod
    def _resolve_sqlite_path(url: str) -> str:
        if url.startswith("sqlite:///"):
            return url[len("sqlite:///"):]
        if url == "sqlite:///:memory:":
            return ":memory:"
        raise ValueError(
            "Local runner supports sqlite:/// URLs. "
            "For PostgreSQL, apply backend/migrations/001 & 002 SQL files and use psycopg."
        )

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if self._db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._memory_conn is not None:
                yield self._memory_conn
                self._memory_conn.commit()
            else:
                conn = self._open_connection()
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

    def init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(SQLITE_SCHEMA_SQL)

    def generate_next_officer_id(self, conn: sqlite3.Connection) -> str:
        year = datetime.now(timezone.utc).year
        conn.execute(
            "INSERT INTO officer_id_counters (year, last_seq) VALUES (?, 1) "
            "ON CONFLICT(year) DO UPDATE SET last_seq = last_seq + 1",
            (year,),
        )
        row = conn.execute(
            "SELECT last_seq FROM officer_id_counters WHERE year = ?", (year,)
        ).fetchone()
        seq = int(row["last_seq"])
        return f"{self.officer_id_prefix}-{year}-{seq:06d}"

    def generate_next_case_id(self, conn: sqlite3.Connection) -> str:
        year = datetime.now(timezone.utc).year
        conn.execute(
            "INSERT INTO case_id_counters (year, last_seq) VALUES (?, 1) "
            "ON CONFLICT(year) DO UPDATE SET last_seq = last_seq + 1",
            (year,),
        )
        row = conn.execute(
            "SELECT last_seq FROM case_id_counters WHERE year = ?", (year,)
        ).fetchone()
        seq = int(row["last_seq"])
        return f"CIA-CASE-{year}-{seq:06d}"

    def bootstrap_super_admin(self, settings: Settings) -> dict | None:
        with self.connection() as conn:
            existing = conn.execute(
                "SELECT id FROM officers WHERE role = ? LIMIT 1",
                (Role.SUPER_ADMIN.value,),
            ).fetchone()
            if existing:
                return None

            now = utc_now_iso()
            user_id = str(uuid.uuid4())
            officer_id = self.generate_next_officer_id(conn)
            perms = ROLE_DEFAULT_PERMISSIONS[Role.SUPER_ADMIN]
            conn.execute(
                """
                INSERT INTO officers (
                    id, officer_id, full_name, email, phone, phone_verified,
                    password_hash, auth_provider, role, department, designation,
                    jurisdiction, permissions_json, account_status, approval_status,
                    approved_by, approved_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    officer_id,
                    settings.bootstrap_super_admin_name,
                    settings.bootstrap_super_admin_email.strip().lower(),
                    None,
                    0,
                    hash_password(settings.bootstrap_super_admin_password),
                    "local",
                    Role.SUPER_ADMIN.value,
                    "Cyber Crime Headquarters",
                    "Super Admin / Nodal Officer",
                    "National",
                    json.dumps(perms),
                    AccountStatus.APPROVED.value,
                    ApprovalStatus.APPROVED.value,
                    user_id,
                    now,
                    now,
                    now,
                ),
            )
            return {
                "id": user_id,
                "officer_id": officer_id,
                "email": settings.bootstrap_super_admin_email.strip().lower(),
            }
