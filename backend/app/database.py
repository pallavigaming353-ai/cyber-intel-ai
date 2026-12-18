"""Dual-dialect Database Manager (PostgreSQL via psycopg v3 + SQLite for local dev/CI).

Supports:
  - Production / Staging: `postgresql://...` or `postgres://...` (Neon / Supabase / RDS)
  - Local Dev / Automated Tests: `sqlite:///...` or `sqlite:///:memory:`
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import Settings
from app.models import AccountStatus, ApprovalStatus, ROLE_DEFAULT_PERMISSIONS, Role
from app.security import hash_password

MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"
# Fixed 64-bit signed advisory lock key serializing PostgreSQL schema migrations
MIGRATION_ADVISORY_LOCK_KEY = 682745190312456790


def _strip_outer_transaction(sql_text: str) -> str:
    """Strip top-level BEGIN; / COMMIT; wrappers so migrations execute atomically
    inside Database.init_schema()'s pg_advisory_xact_lock transaction."""
    cleaned = re.sub(r"^(\s*(?:--[^\n]*\n|\s)*)BEGIN\s*;\s*", r"\1", sql_text, count=1, flags=re.I)
    cleaned = re.sub(r"\s*COMMIT\s*;(\s*(?:--[^\n]*\n|\s)*)$", r"\1", cleaned, count=1, flags=re.I)
    return cleaned


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def translate_qmark_to_pyformat(sql: str) -> str:
    """Convert SQLite `?` parameter placeholders to psycopg `%s` outside string literals."""
    out: list[str] = []
    in_single = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch == "'":
            if in_single and i + 1 < len(sql) and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            in_single = not in_single
            out.append(ch)
        elif ch == "?" and not in_single:
            out.append("%s")
        elif ch == "%" and not in_single:
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class _PostgresCompatConnection:
    """Thin wrapper around a psycopg v3 connection exposing SQLite-compatible `.execute()`."""

    dialect: str = "postgresql"

    def __init__(self, raw_conn: Any) -> None:
        self._conn = raw_conn

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        pg_sql = translate_qmark_to_pyformat(sql)
        cur = self._conn.cursor()
        cur.execute(pg_sql, params or None)
        return cur

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


SQLITE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    filename TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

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
        role IN ('super_admin', 'hq_admin', 'cell_admin', 'admin', 'senior_officer', 'investigating_officer', 'auditor')
    ),
    cyber_cell_id TEXT,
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
    must_rotate_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_officers_officer_id ON officers(officer_id);
CREATE INDEX IF NOT EXISTS idx_officers_status ON officers(account_status);
CREATE INDEX IF NOT EXISTS idx_officers_email ON officers(email);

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

CREATE TABLE IF NOT EXISTS cyber_cells (
    cell_id TEXT PRIMARY KEY,
    cell_name TEXT NOT NULL UNIQUE,
    jurisdiction TEXT NOT NULL,
    incharge_user_id TEXT REFERENCES officers(id),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_by TEXT REFERENCES officers(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cyber_cells_incharge ON cyber_cells(incharge_user_id);
CREATE INDEX IF NOT EXISTS idx_officers_cyber_cell ON officers(cyber_cell_id);

CREATE TABLE IF NOT EXISTS osint_search_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS osint_searches (
    search_id TEXT PRIMARY KEY,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    module TEXT NOT NULL,
    masked_target TEXT NOT NULL,
    target_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partial', 'failed')),
    sources_json TEXT NOT NULL DEFAULT '[]',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    findings_count INTEGER NOT NULL DEFAULT 0,
    findings_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osint_searches_cell ON osint_searches(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_osint_searches_officer ON osint_searches(officer_user_id);
CREATE INDEX IF NOT EXISTS idx_osint_searches_officer_id ON osint_searches(officer_id);
CREATE INDEX IF NOT EXISTS idx_osint_searches_created ON osint_searches(created_at);

CREATE TABLE IF NOT EXISTS hq_inspection_requests (
    request_id TEXT PRIMARY KEY,
    hq_requester_user_id TEXT NOT NULL REFERENCES officers(id),
    hq_requester_officer_id TEXT NOT NULL,
    target_cell_id TEXT NOT NULL REFERENCES cyber_cells(cell_id),
    purpose_category TEXT NOT NULL CHECK (
        purpose_category IN (
            'performance_monitoring',
            'work_verification',
            'administrative_inspection',
            'compliance_review',
            'internal_audit',
            'authorised_investigation'
        )
    ),
    reason TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (
        scope_type IN ('officer_history', 'search_ids', 'date_range', 'findings')
    ),
    scope_json TEXT NOT NULL DEFAULT '{}',
    requested_duration_hours INTEGER NOT NULL CHECK (requested_duration_hours >= 1 AND requested_duration_hours <= 168),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'approved', 'rejected', 'revoked', 'expired')
    ),
    decided_by_user_id TEXT REFERENCES officers(id),
    decided_by_officer_id TEXT,
    decision_note TEXT,
    decided_at TEXT,
    access_starts_at TEXT,
    access_expires_at TEXT,
    revoked_by_user_id TEXT REFERENCES officers(id),
    revoked_at TEXT,
    revoke_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hq_insp_target_cell ON hq_inspection_requests(target_cell_id);
CREATE INDEX IF NOT EXISTS idx_hq_insp_requester ON hq_inspection_requests(hq_requester_user_id);
CREATE INDEX IF NOT EXISTS idx_hq_insp_status ON hq_inspection_requests(status);

CREATE TABLE IF NOT EXISTS hq_inspection_access_logs (
    access_log_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES hq_inspection_requests(request_id) ON DELETE CASCADE,
    hq_user_id TEXT NOT NULL REFERENCES officers(id),
    hq_officer_id TEXT NOT NULL,
    target_cell_id TEXT NOT NULL REFERENCES cyber_cells(cell_id),
    action TEXT NOT NULL CHECK (action IN ('records_viewed', 'records_exported')),
    search_ids_json TEXT NOT NULL DEFAULT '[]',
    records_count INTEGER NOT NULL DEFAULT 0,
    sha256_hash TEXT,
    ip_address TEXT,
    accessed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hq_insp_access_req ON hq_inspection_access_logs(request_id);
CREATE INDEX IF NOT EXISTS idx_hq_insp_access_cell ON hq_inspection_access_logs(target_cell_id);

CREATE TABLE IF NOT EXISTS intelligence_jobs (
    job_id TEXT PRIMARY KEY,
    search_id TEXT NOT NULL REFERENCES osint_searches(search_id) ON DELETE CASCADE,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    identifier_type TEXT NOT NULL CHECK (
        identifier_type IN (
            'phone', 'email', 'username', 'profile_url',
            'domain', 'ip', 'url', 'file_hash'
        )
    ),
    masked_target TEXT NOT NULL,
    target_sha256 TEXT NOT NULL,
    execution_mode TEXT NOT NULL DEFAULT 'passive' CHECK (
        execution_mode IN ('passive', 'authorised_active')
    ),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')
    ),
    execution_plan_json TEXT NOT NULL DEFAULT '{}',
    modules_requested_json TEXT NOT NULL DEFAULT '[]',
    modules_completed_json TEXT NOT NULL DEFAULT '[]',
    modules_failed_json TEXT NOT NULL DEFAULT '[]',
    evidence_count INTEGER NOT NULL DEFAULT 0,
    relationships_count INTEGER NOT NULL DEFAULT 0,
    contradictions_count INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_intel_jobs_search ON intelligence_jobs(search_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_cell ON intelligence_jobs(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_officer ON intelligence_jobs(officer_user_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_case ON intelligence_jobs(case_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_created ON intelligence_jobs(created_at);

CREATE TABLE IF NOT EXISTS intelligence_job_tasks (
    task_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES intelligence_jobs(job_id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    worker_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN (
            'queued', 'running', 'completed', 'partial', 'failed',
            'not_configured', 'rate_limited', 'cancelled', 'blocked_policy'
        )
    ),
    attempts INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TEXT,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_intel_tasks_job ON intelligence_job_tasks(job_id);
CREATE INDEX IF NOT EXISTS idx_intel_tasks_tool ON intelligence_job_tasks(tool_name);

CREATE TABLE IF NOT EXISTS normalized_evidence (
    evidence_id TEXT PRIMARY KEY,
    job_id TEXT REFERENCES intelligence_jobs(job_id) ON DELETE CASCADE,
    search_id TEXT NOT NULL REFERENCES osint_searches(search_id) ON DELETE CASCADE,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    officer_id TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (
        source_type IN (
            'internal_osint',
            'threat_intel_platform',
            'passive_recon_worker',
            'active_assessment_worker',
            'knowledge_graph'
        )
    ),
    source_url TEXT NOT NULL,
    target_identifier TEXT NOT NULL,
    target_type TEXT NOT NULL,
    observed_entity_type TEXT NOT NULL,
    observed_entity_value TEXT NOT NULL,
    finding_summary TEXT NOT NULL,
    raw_reference_hash TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    event_timestamp TEXT,
    confidence_score REAL NOT NULL DEFAULT 0.25 CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('verified', 'corroborated', 'unverified', 'disputed', 'false_positive')
    ),
    classification TEXT NOT NULL DEFAULT 'unverified_indicator' CHECK (
        classification IN (
            'verified_fact',
            'corroborated_indicator',
            'unverified_indicator',
            'analytical_hypothesis',
            'false_positive',
            'contradictory_evidence'
        )
    ),
    false_positive_risk TEXT NOT NULL DEFAULT 'medium' CHECK (
        false_positive_risk IN ('low', 'medium', 'high')
    ),
    contradiction_flags_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_norm_ev_job ON normalized_evidence(job_id);
CREATE INDEX IF NOT EXISTS idx_norm_ev_search ON normalized_evidence(search_id);
CREATE INDEX IF NOT EXISTS idx_norm_ev_cell ON normalized_evidence(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_norm_ev_entity ON normalized_evidence(observed_entity_type, observed_entity_value);
CREATE INDEX IF NOT EXISTS idx_norm_ev_hash ON normalized_evidence(raw_reference_hash);

CREATE TABLE IF NOT EXISTS kg_entities (
    entity_id TEXT PRIMARY KEY,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    entity_type TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    confidence_score REAL NOT NULL DEFAULT 0.30 CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('verified', 'corroborated', 'unverified', 'disputed', 'false_positive')
    ),
    source_tools_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    opencti_stix_id TEXT,
    attributes_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_kg_entities_cell_val ON kg_entities(cyber_cell_id, entity_type, canonical_value);
CREATE INDEX IF NOT EXISTS idx_kg_entities_case ON kg_entities(case_id);

CREATE TABLE IF NOT EXISTS kg_relationships (
    relationship_id TEXT PRIMARY KEY,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    source_entity_id TEXT NOT NULL REFERENCES kg_entities(entity_id) ON DELETE CASCADE,
    target_entity_id TEXT NOT NULL REFERENCES kg_entities(entity_id) ON DELETE CASCADE,
    relationship_type TEXT NOT NULL,
    originating_evidence_id TEXT NOT NULL REFERENCES normalized_evidence(evidence_id) ON DELETE CASCADE,
    supporting_sources_json TEXT NOT NULL DEFAULT '[]',
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    confidence_score REAL NOT NULL DEFAULT 0.30 CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('verified', 'corroborated', 'unverified', 'disputed', 'false_positive')
    ),
    contradiction_notes_json TEXT NOT NULL DEFAULT '[]',
    opencti_stix_rel_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_kg_rel_cell ON kg_relationships(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_kg_rel_src ON kg_relationships(source_entity_id);
CREATE INDEX IF NOT EXISTS idx_kg_rel_tgt ON kg_relationships(target_entity_id);

CREATE TABLE IF NOT EXISTS active_scan_authorisations (
    auth_id TEXT PRIMARY KEY,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    target_host TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'ip', 'url')),
    authorised_by_user_id TEXT NOT NULL REFERENCES officers(id),
    authorised_by_officer_id TEXT NOT NULL,
    lawful_authority_ref TEXT NOT NULL,
    approved_templates_json TEXT NOT NULL DEFAULT '[]',
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_active_auth_host ON active_scan_authorisations(target_host, status);
CREATE INDEX IF NOT EXISTS idx_active_auth_cell ON active_scan_authorisations(cyber_cell_id);
"""


class Database:
    """Thread-safe dual-dialect Database manager (PostgreSQL + SQLite)."""

    def __init__(self, database_url: str, officer_id_prefix: str = "CIA-OFF") -> None:
        self.database_url = database_url.strip()
        self.officer_id_prefix = officer_id_prefix
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None

        if self.database_url.startswith(("postgresql://", "postgres://")):
            self.dialect = "postgresql"
            self._db_path = ""
            # Normalize legacy postgres:// scheme for psycopg v3
            if self.database_url.startswith("postgres://"):
                self.database_url = "postgresql://" + self.database_url[len("postgres://"):]
        elif self.database_url.startswith("sqlite:///"):
            self.dialect = "sqlite"
            self._db_path = self.database_url[len("sqlite:///"):]
            if self._db_path != ":memory:":
                Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
            else:
                self._memory_conn = self._open_sqlite()
        elif self.database_url == "sqlite:///:memory:":
            self.dialect = "sqlite"
            self._db_path = ":memory:"
            self._memory_conn = self._open_sqlite()
        else:
            raise ValueError(
                "Unsupported DATABASE_URL scheme. Expected postgresql:// or sqlite:///."
            )

    def _open_sqlite(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if self._db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _open_postgres(self) -> _PostgresCompatConnection:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL driver 'psycopg[binary]' is required for postgresql:// DATABASE_URL. "
                "Install it with: pip install 'psycopg[binary]>=3.2.0'"
            ) from exc
        raw = psycopg.connect(self.database_url, row_factory=dict_row, connect_timeout=10)
        return _PostgresCompatConnection(raw)

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.dialect == "postgresql":
            conn = self._open_postgres()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            return

        with self._lock:
            if self._memory_conn is not None:
                yield self._memory_conn
                self._memory_conn.commit()
            else:
                conn = self._open_sqlite()
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

    def init_schema(self) -> None:
        if self.dialect == "postgresql":
            migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
            with self.connection() as conn:
                conn.execute(
                    "SELECT pg_advisory_xact_lock(?)",
                    (MIGRATION_ADVISORY_LOCK_KEY,),
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        filename TEXT PRIMARY KEY,
                        sha256 TEXT NOT NULL,
                        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
                applied_rows = conn.execute(
                    "SELECT filename, sha256 FROM schema_migrations"
                ).fetchall()
                applied = {r["filename"]: r["sha256"] for r in applied_rows}

                for mf in migration_files:
                    sql_text = mf.read_text(encoding="utf-8")
                    checksum = hashlib.sha256(sql_text.encode("utf-8")).hexdigest()
                    if mf.name in applied:
                        if applied[mf.name] != checksum:
                            raise RuntimeError(
                                f"Migration checksum mismatch for '{mf.name}': "
                                f"recorded={applied[mf.name]}, current={checksum}. "
                                "Refusing to proceed."
                            )
                        continue
                    conn._conn.execute(_strip_outer_transaction(sql_text))
                    conn.execute(
                        "INSERT INTO schema_migrations (filename, sha256, applied_at) VALUES (?, ?, ?)",
                        (mf.name, checksum, utc_now_iso()),
                    )
            return

        with self.connection() as conn:
            conn.executescript(SQLITE_SCHEMA_SQL)
            # Idempotently add must_rotate_password if upgrading an existing local SQLite DB
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(officers)").fetchall()}
            if "must_rotate_password" not in cols:
                conn.execute(
                    "ALTER TABLE officers ADD COLUMN must_rotate_password INTEGER NOT NULL DEFAULT 0"
                )
            if "cyber_cell_id" not in cols:
                conn.execute("ALTER TABLE officers ADD COLUMN cyber_cell_id TEXT")

    def ping(self) -> dict[str, Any]:
        """Verify live database connectivity and return latency & dialect (no credentials)."""
        t0 = time.perf_counter()
        with self.connection() as conn:
            if self.dialect == "postgresql":
                ver = conn.execute("SELECT version() AS v").fetchone()["v"]
                # Also verify core table exists
                cnt = conn.execute("SELECT COUNT(*) AS c FROM officers").fetchone()["c"]
            else:
                ver = f"SQLite {sqlite3.sqlite_version}"
                cnt = conn.execute("SELECT COUNT(*) AS c FROM officers").fetchone()["c"]
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "connected": True,
            "dialect": self.dialect,
            "server_version": str(ver).split("\n")[0][:80],
            "officers_table_accessible": True,
            "officers_count": int(cnt),
            "latency_ms": latency_ms,
        }

    def generate_next_officer_id(self, conn: Any) -> str:
        year = datetime.now(timezone.utc).year
        conn.execute(
            "INSERT INTO officer_id_counters (year, last_seq) VALUES (?, 1) "
            "ON CONFLICT(year) DO UPDATE SET last_seq = officer_id_counters.last_seq + 1",
            (year,),
        )
        row = conn.execute(
            "SELECT last_seq FROM officer_id_counters WHERE year = ?", (year,)
        ).fetchone()
        seq = int(row["last_seq"])
        return f"{self.officer_id_prefix}-{year}-{seq:06d}"

    def generate_next_case_id(self, conn: Any) -> str:
        year = datetime.now(timezone.utc).year
        conn.execute(
            "INSERT INTO case_id_counters (year, last_seq) VALUES (?, 1) "
            "ON CONFLICT(year) DO UPDATE SET last_seq = case_id_counters.last_seq + 1",
            (year,),
        )
        row = conn.execute(
            "SELECT last_seq FROM case_id_counters WHERE year = ?", (year,)
        ).fetchone()
        seq = int(row["last_seq"])
        return f"CIA-CASE-{year}-{seq:06d}"

    def generate_next_search_id(self, conn: Any) -> str:
        year = datetime.now(timezone.utc).year
        conn.execute(
            "INSERT INTO osint_search_id_counters (year, last_seq) VALUES (?, 1) "
            "ON CONFLICT(year) DO UPDATE SET last_seq = osint_search_id_counters.last_seq + 1",
            (year,),
        )
        row = conn.execute(
            "SELECT last_seq FROM osint_search_id_counters WHERE year = ?", (year,)
        ).fetchone()
        seq = int(row["last_seq"])
        return f"CIA-OSINT-{year}-{seq:06d}"

    def bootstrap_super_admin(self, settings: Settings) -> dict | None:
        """Create initial Super Admin on first empty DB init with mandatory password rotation.

        If a Super Admin already exists, returns None cleanly even when
        BOOTSTRAP_SUPER_ADMIN_PASSWORD is unset (safe normal restarts).
        If the database has no Super Admin, raises a clear RuntimeError unless a
        valid BOOTSTRAP_SUPER_ADMIN_PASSWORD (>= 12 chars, non-placeholder) is set.
        """
        with self.connection() as conn:
            existing = conn.execute(
                "SELECT id FROM officers WHERE role = ? LIMIT 1",
                (Role.SUPER_ADMIN.value,),
            ).fetchone()
            if existing:
                return None

            pwd = (settings.bootstrap_super_admin_password or "").strip()
            if not pwd or pwd.startswith("REPLACE_WITH") or len(pwd) < 12:
                raise RuntimeError(
                    "Initial Super Admin bootstrap required: database has no Super Admin "
                    "account and BOOTSTRAP_SUPER_ADMIN_PASSWORD is missing or shorter than "
                    "12 characters. Set BOOTSTRAP_SUPER_ADMIN_PASSWORD for first-time "
                    "initialization, then remove it after rotating the password."
                )

            now = utc_now_iso()
            user_id = str(uuid.uuid4())
            officer_id = self.generate_next_officer_id(conn)
            perms = ROLE_DEFAULT_PERMISSIONS[Role.SUPER_ADMIN]
            bool_false = False if self.dialect == "postgresql" else 0
            bool_true = True if self.dialect == "postgresql" else 1

            conn.execute(
                """
                INSERT INTO officers (
                    id, officer_id, full_name, email, phone, phone_verified,
                    password_hash, auth_provider, role, department, designation,
                    jurisdiction, permissions_json, account_status, approval_status,
                    approved_by, approved_at, must_rotate_password, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    officer_id,
                    settings.bootstrap_super_admin_name,
                    settings.bootstrap_super_admin_email.strip().lower(),
                    None,
                    bool_false,
                    hash_password(pwd),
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
                    bool_true,
                    now,
                    now,
                ),
            )
            return {
                "id": user_id,
                "officer_id": officer_id,
                "email": settings.bootstrap_super_admin_email.strip().lower(),
            }
