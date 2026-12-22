"""Dual-dialect Database Manager (PostgreSQL via psycopg v3 + psycopg_pool, and SQLite).

Supports:
  - Production / Staging / CI: `postgresql://...` or `postgres://...` with pooled connections
  - Local Dev / Lightweight tests: `sqlite:///...` or `sqlite:///:memory:`
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import Settings
from app.models import AccountStatus, ApprovalStatus, ROLE_DEFAULT_PERMISSIONS, Role
from app.security import hash_password

_PLACEHOLDER_PREFIXES = ("REPLACE_WITH", "CHANGEME", "CHANGE_ME", "YOUR_")
# Fixed 64-bit signed advisory lock key serializing concurrent PostgreSQL migrations.
SCHEMA_MIGRATION_ADVISORY_LOCK_KEY = 682745190312456101
_MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _strip_outer_transaction(sql_text: str) -> str:
    """Strip top-level BEGIN;/COMMIT; so migrations run atomically inside our managed tx."""
    cleaned = re.sub(
        r"^(\s*(?:--[^\n]*\n|\s)*)BEGIN\s*;\s*", r"\1", sql_text, count=1, flags=re.IGNORECASE
    )
    cleaned = re.sub(
        r"\s*COMMIT\s*;(\s*(?:--[^\n]*\n|\s)*)$", r"\1", cleaned, count=1, flags=re.IGNORECASE
    )
    return cleaned


def translate_qmark_to_pyformat(sql: str, has_params: bool = True) -> str:
    """Convert SQLite `?` placeholders to psycopg `%s` outside single-quoted literals.

    When `has_params` is True, also escapes literal `%` characters as `%%` so psycopg
    never mistakes them for format specifiers.
    """
    out: list[str] = []
    in_single = False
    i = 0
    length = len(sql)
    while i < length:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < length and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        elif ch == "%" and has_params:
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class _PostgresCompatConnection:
    """Thin wrapper over a pooled psycopg v3 connection exposing SQLite-like `.execute()`."""

    dialect: str = "postgresql"

    def __init__(self, raw_conn: Any) -> None:
        self._conn = raw_conn

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] | None = None) -> Any:
        use_params = bool(params)
        translated = translate_qmark_to_pyformat(sql, has_params=use_params)
        if use_params:
            return self._conn.execute(translated, tuple(params))  # type: ignore[arg-type]
        return self._conn.execute(translated)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()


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
    must_rotate_password INTEGER NOT NULL DEFAULT 0,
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

CREATE TABLE IF NOT EXISTS login_attempts (
    email TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_failed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS request_nonces (
    nonce TEXT PRIMARY KEY,
    scope TEXT NOT NULL DEFAULT 'worker',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_request_nonces_expires_at ON request_nonces(expires_at);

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

CREATE TABLE IF NOT EXISTS run_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS evidence_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS osint_runs (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    requested_by_user_id TEXT NOT NULL REFERENCES officers(id),
    requested_by_officer_id TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    lawful_purpose TEXT NOT NULL,
    providers_requested_json TEXT NOT NULL DEFAULT '[]',
    use_mock INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running' CHECK (
        status IN ('pending', 'running', 'completed', 'partial', 'failed', 'cancelled')
    ),
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_osint_runs_case ON osint_runs(case_id);

CREATE TABLE IF NOT EXISTS provider_executions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES osint_runs(run_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    provider_name TEXT NOT NULL,
    category TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'live',
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'running', 'ok', 'no_data', 'not_configured', 'rate_limited', 'timeout', 'cancelled', 'error')
    ),
    error_class TEXT,
    error_message TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    observation_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_provider_exec_run ON provider_executions(run_id);

CREATE TABLE IF NOT EXISTS osint_observations (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES osint_runs(run_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    provider_name TEXT NOT NULL,
    category TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'live',
    data_status TEXT NOT NULL CHECK (
        data_status IN ('found', 'not_found', 'unavailable', 'rate_limited', 'not_configured', 'mock')
    ),
    observation_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_payload_json TEXT NOT NULL DEFAULT '{}',
    normalized_json TEXT NOT NULL DEFAULT '{}',
    confidence TEXT NOT NULL DEFAULT 'low' CHECK (
        confidence IN ('high', 'medium', 'low', 'informational')
    ),
    confidence_rationale TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('unverified', 'verified', 'rejected')
    ),
    freshness_status TEXT NOT NULL DEFAULT 'fresh',
    limitations TEXT NOT NULL DEFAULT '',
    evidence_sha256 TEXT,
    retrieved_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osint_obs_case ON osint_observations(case_id);
CREATE INDEX IF NOT EXISTS idx_osint_obs_run ON osint_observations(run_id);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    run_id TEXT REFERENCES osint_runs(run_id) ON DELETE SET NULL,
    observation_id TEXT REFERENCES osint_observations(id) ON DELETE SET NULL,
    artifact_name TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    content_type TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    storage_relpath TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    acquisition_method TEXT NOT NULL,
    collected_by_user_id TEXT NOT NULL REFERENCES officers(id),
    collected_by_officer_id TEXT NOT NULL,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    duplicate_of_evidence_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    acquired_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_artifacts(case_id);

CREATE TABLE IF NOT EXISTS intel_entities (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    display_label TEXT NOT NULL,
    observation_count INTEGER NOT NULL DEFAULT 1,
    source_providers_json TEXT NOT NULL DEFAULT '[]',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE (case_id, entity_type, canonical_value)
);

CREATE TABLE IF NOT EXISTS intel_relationships (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    src_entity_id TEXT NOT NULL REFERENCES intel_entities(id) ON DELETE CASCADE,
    dst_entity_id TEXT NOT NULL REFERENCES intel_entities(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    match_strength TEXT NOT NULL CHECK (match_strength IN ('confirmed_exact', 'corroborated', 'possible_lead')),
    confidence_rationale TEXT NOT NULL,
    explanation TEXT NOT NULL,
    supporting_providers_json TEXT NOT NULL DEFAULT '[]',
    supporting_observation_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    first_observed_at TEXT NOT NULL,
    UNIQUE (case_id, src_entity_id, dst_entity_id, relation_type)
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    run_id TEXT REFERENCES osint_runs(run_id) ON DELETE SET NULL,
    observation_id TEXT REFERENCES osint_observations(id) ON DELETE SET NULL,
    event_time TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    summary TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'informational',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS case_reports (
    report_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    format TEXT NOT NULL CHECK (format IN ('json', 'pdf')),
    generated_by_user_id TEXT NOT NULL REFERENCES officers(id),
    generated_by_officer_id TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    generated_at TEXT NOT NULL
);
"""


class Database:
    """Dual-dialect Database manager supporting pooled PostgreSQL and SQLite."""

    def __init__(
        self,
        database_url: str,
        officer_id_prefix: str = "CIA-OFF",
        pool_min_size: int = 1,
        pool_max_size: int = 10,
    ) -> None:
        self.database_url = database_url.strip()
        self.officer_id_prefix = officer_id_prefix
        self._lock = threading.RLock()
        self._pool: Any = None
        self._memory_conn: sqlite3.Connection | None = None
        self._db_path: str = ""

        if self.database_url.startswith(("postgresql://", "postgres://")):
            self.dialect = "postgresql"
            if self.database_url.startswith("postgres://"):
                self.database_url = "postgresql://" + self.database_url[len("postgres://"):]
            self._init_pg_pool(pool_min_size, pool_max_size)
        elif self.database_url == "sqlite:///:memory:":
            self.dialect = "sqlite"
            self._db_path = ":memory:"
            self._memory_conn = self._open_sqlite()
        elif self.database_url.startswith("sqlite:///"):
            self.dialect = "sqlite"
            self._db_path = self.database_url[len("sqlite:///"):]
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        else:
            raise ValueError(
                f"Unsupported DATABASE_URL scheme. Expected 'postgresql://', 'postgres://', or 'sqlite:///'."
            )

    def _init_pg_pool(self, min_size: int, max_size: int) -> None:
        try:
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL support requires 'psycopg[binary]>=3.2.0' and 'psycopg-pool>=3.2.0'."
            ) from exc

        self._pool = ConnectionPool(
            conninfo=self.database_url,
            min_size=min_size,
            max_size=max_size,
            timeout=10.0,
            kwargs={"row_factory": dict_row, "connect_timeout": 10},
            open=True,
        )

    def bool_val(self, value: bool) -> bool | int:
        return bool(value) if self.dialect == "postgresql" else (1 if value else 0)

    def _open_sqlite(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 10000;")
        if self._db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.dialect == "postgresql":
            if self._pool is None:
                raise RuntimeError("PostgreSQL connection pool is closed.")
            with self._pool.connection() as raw_conn:
                compat = _PostgresCompatConnection(raw_conn)
                try:
                    yield compat
                    raw_conn.commit()
                except Exception:
                    raw_conn.rollback()
                    raise
            return

        with self._lock:
            if self._memory_conn is not None:
                try:
                    yield self._memory_conn
                    self._memory_conn.commit()
                except Exception:
                    self._memory_conn.rollback()
                    raise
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

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            self._pool = None
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def init_schema(self, migrations_dir: Path | None = None) -> list[str]:
        """Initialize schema idempotently; returns list of newly applied migration filenames."""
        if self.dialect == "postgresql":
            return self._apply_postgres_migrations(migrations_dir or _MIGRATIONS_DIR)

        with self.connection() as conn:
            conn.executescript(SQLITE_SCHEMA_SQL)
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(officers)").fetchall()
            }
            if "must_rotate_password" not in cols:
                conn.execute(
                    "ALTER TABLE officers ADD COLUMN must_rotate_password INTEGER NOT NULL DEFAULT 0"
                )
        return []

    def _apply_postgres_migrations(self, migrations_dir: Path) -> list[str]:
        sql_files = sorted(migrations_dir.glob("*.sql"))
        if not sql_files:
            raise RuntimeError(f"No SQL migration files found in {migrations_dir}")

        applied_now: list[str] = []
        with self.connection() as conn:
            # Serialize concurrent migrations across processes/replicas
            conn.execute(
                "SELECT pg_advisory_xact_lock(?)",
                (SCHEMA_MIGRATION_ADVISORY_LOCK_KEY,),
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
            existing = {
                row["filename"]: row["sha256"]
                for row in conn.execute(
                    "SELECT filename, sha256 FROM schema_migrations"
                ).fetchall()
            }
            for sql_file in sql_files:
                raw_text = sql_file.read_text(encoding="utf-8")
                checksum = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
                if sql_file.name in existing:
                    if existing[sql_file.name] != checksum:
                        raise RuntimeError(
                            f"Migration checksum mismatch for '{sql_file.name}': "
                            "previously applied migration file was modified."
                        )
                    continue
                body = _strip_outer_transaction(raw_text)
                conn._conn.execute(body)
                conn.execute(
                    "INSERT INTO schema_migrations (filename, sha256, applied_at) VALUES (?, ?, ?)",
                    (sql_file.name, checksum, utc_now_iso()),
                )
                applied_now.append(sql_file.name)
        return applied_now

    def ping(self) -> dict[str, Any]:
        """Lightweight database health & pool diagnostic (never exposes credentials/URL)."""
        try:
            with self.connection() as conn:
                if self.dialect == "postgresql":
                    ver_row = conn.execute("SELECT version() AS v").fetchone()
                    ver = str(ver_row["v"]).split(",")[0] if ver_row else "PostgreSQL"
                    pool_stats = self._pool.get_stats() if self._pool is not None else {}
                    return {
                        "ok": True,
                        "dialect": "postgresql",
                        "version": ver,
                        "pool_size": pool_stats.get("pool_size"),
                        "pool_available": pool_stats.get("pool_available"),
                    }
                conn.execute("SELECT 1").fetchone()
                return {
                    "ok": True,
                    "dialect": "sqlite",
                    "version": f"SQLite {sqlite3.sqlite_version}",
                }
        except Exception as exc:
            return {
                "ok": False,
                "dialect": self.dialect,
                "error": exc.__class__.__name__,
            }

    def generate_next_officer_id(self, conn: Any) -> str:
        """Collision-resistant atomic sequential Officer ID (e.g. CIA-OFF-2026-000001)."""
        if self.dialect == "postgresql":
            row = conn.execute(
                "SELECT generate_next_officer_id(?) AS officer_id",
                (self.officer_id_prefix,),
            ).fetchone()
            return str(row["officer_id"])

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

    def generate_next_case_id(self, conn: Any) -> str:
        """Collision-resistant atomic sequential Case ID (e.g. CIA-CASE-2026-000001)."""
        if self.dialect == "postgresql":
            row = conn.execute(
                "SELECT generate_next_case_id(?) AS case_id",
                ("CIA-CASE",),
            ).fetchone()
            return str(row["case_id"])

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

    def _generate_prefixed_id(self, conn: Any, table: str, prefix: str) -> str:
        if self.dialect == "postgresql":
            row = conn.execute(
                "SELECT generate_next_prefixed_id(?, ?) AS gen_id",
                (table, prefix),
            ).fetchone()
            return str(row["gen_id"])

        year = datetime.now(timezone.utc).year
        conn.execute(
            f"INSERT INTO {table} (year, last_seq) VALUES (?, 1) "
            "ON CONFLICT(year) DO UPDATE SET last_seq = last_seq + 1",
            (year,),
        )
        row = conn.execute(f"SELECT last_seq FROM {table} WHERE year = ?", (year,)).fetchone()
        return f"{prefix}-{year}-{int(row['last_seq']):06d}"

    def generate_next_run_id(self, conn: Any) -> str:
        return self._generate_prefixed_id(conn, "run_id_counters", "CIA-RUN")

    def generate_next_evidence_id(self, conn: Any) -> str:
        return self._generate_prefixed_id(conn, "evidence_id_counters", "CIA-EV")

    def bootstrap_super_admin(self, settings: Settings) -> dict | None:
        """Create initial Super Admin if no Super Admin exists yet."""
        with self.connection() as conn:
            existing = conn.execute(
                "SELECT id FROM officers WHERE role = ? LIMIT 1",
                (Role.SUPER_ADMIN.value,),
            ).fetchone()
            if existing:
                return None

            pwd = (settings.bootstrap_super_admin_password or "").strip()
            upper = pwd.upper()
            if (
                not pwd
                or len(pwd) < 12
                or any(upper.startswith(p) for p in _PLACEHOLDER_PREFIXES)
            ):
                raise RuntimeError(
                    "Initial Super Admin bootstrap required: database has no Super Admin "
                    "and BOOTSTRAP_SUPER_ADMIN_PASSWORD is missing, shorter than 12 characters, "
                    "or a placeholder value. Set BOOTSTRAP_SUPER_ADMIN_PASSWORD for first-time "
                    "initialization, rotate it immediately on login, and remove it afterwards."
                )

            must_rotate = self.bool_val(settings.bootstrap_must_rotate_password)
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
                    approved_by, approved_at, must_rotate_password, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    officer_id,
                    settings.bootstrap_super_admin_name,
                    settings.bootstrap_super_admin_email.strip().lower(),
                    None,
                    self.bool_val(False),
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
                    must_rotate,
                    now,
                    now,
                ),
            )
            return {
                "id": user_id,
                "officer_id": officer_id,
                "email": settings.bootstrap_super_admin_email.strip().lower(),
                "must_rotate_password": bool(settings.bootstrap_must_rotate_password),
            }
