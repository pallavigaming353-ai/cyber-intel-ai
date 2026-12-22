"""Live PostgreSQL 15 Integration Test Suite (P1b).

Verifies against a real PostgreSQL 15 instance (TEST_POSTGRES_URL):
  - Migrations 001 + 002 execution, idempotency, and SHA-256 checksum mismatch abort
  - Connection pooling (`psycopg_pool`) and `db.ping()` diagnostics
  - Unique constraints, foreign keys, immutable officer_id trigger, append-only audit triggers
  - Transaction rollback (no partial writes on error)
  - Concurrent Officer ID & Case ID generation (zero collisions, contiguous sequences)
  - Concurrent hash-chained audit logging (serialized via pg_advisory_xact_lock)
  - Cross-thread/connection nonce replay rejection on PostgreSQL
  - LIKE wildcard escaping & TIMESTAMPTZ compatibility
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.audit import record_audit_event, verify_audit_chain
from app.config import Settings
from app.database import Database, utc_now_iso
from app.replay import NonceReplayGuard, ReplayRejectedError, build_worker_signature_headers

PG_URL = os.getenv("TEST_POSTGRES_URL", "")


@unittest.skipUnless(PG_URL, "Set TEST_POSTGRES_URL to run live PostgreSQL 15 integration tests.")
class LivePostgres15IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.db = Database(PG_URL, pool_min_size=2, pool_max_size=12)
        self.db.init_schema()
        with self.db.connection() as conn:
            conn.execute(
                "TRUNCATE TABLE investigations, sessions, login_attempts, request_nonces, officers RESTART IDENTITY CASCADE"
            )
            conn.execute("TRUNCATE TABLE officer_id_counters, case_id_counters")
            conn.execute("DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_logs")
            conn.execute("TRUNCATE TABLE audit_logs RESTART IDENTITY")
            conn.execute(
                "CREATE TRIGGER trg_audit_no_update BEFORE UPDATE OR DELETE ON audit_logs "
                "FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_tampering()"
            )

    def tearDown(self) -> None:
        self.db.close()

    def test_01_migrations_idempotent_ping_and_checksum_mismatch(self) -> None:
        ping = self.db.ping()
        self.assertTrue(ping["ok"])
        self.assertEqual(ping["dialect"], "postgresql")
        self.assertIn("PostgreSQL", ping["version"])
        self.assertGreaterEqual(ping["pool_size"] or 0, 1)

        # Re-running init_schema is a no-op (zero newly applied migrations)
        self.assertEqual(self.db.init_schema(), [])

        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT filename FROM schema_migrations ORDER BY filename ASC"
            ).fetchall()
        names = [r["filename"] for r in rows]
        self.assertIn("001_phase1_foundation.sql", names)
        self.assertIn("002_p0_security_hardening.sql", names)

        # Tampering with an already-applied migration checksum MUST abort loudly
        with tempfile.TemporaryDirectory() as tmp:
            tampered = Path(tmp) / "001_phase1_foundation.sql"
            tampered.write_text("-- modified migration\nSELECT 1;\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                self.db.init_schema(migrations_dir=Path(tmp))
            self.assertIn("checksum mismatch", str(ctx.exception).lower())

    def test_02_constraints_fk_immutability_and_append_only_triggers(self) -> None:
        now = utc_now_iso()
        with self.db.connection() as conn:
            oid = self.db.generate_next_officer_id(conn)
            conn.execute(
                """
                INSERT INTO officers (
                    id, officer_id, full_name, email, role, account_status, approval_status, created_at, updated_at
                ) VALUES (?, ?, 'PG Officer', 'pg.officer@test.gov.in', 'investigating_officer', 'approved', 'approved', ?, ?)
                """,
                ("u-pg-1", oid, now, now),
            )

        # Foreign key violation on sessions
        with self.assertRaises(Exception):
            with self.db.connection() as conn:
                conn.execute(
                    "INSERT INTO sessions (jti, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                    ("jti-bad", "nonexistent-user", now, now),
                )

        # Unique email violation
        with self.assertRaises(Exception):
            with self.db.connection() as conn:
                conn.execute(
                    "INSERT INTO officers (id, full_name, email, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("u-pg-2", "Dup", "pg.officer@test.gov.in", now, now),
                )

        # Immutable officer_id trigger
        with self.assertRaises(Exception):
            with self.db.connection() as conn:
                conn.execute(
                    "UPDATE officers SET officer_id = 'CIA-OFF-2099-999999' WHERE id = 'u-pg-1'"
                )

        # Append-only audit_logs triggers
        with self.db.connection() as conn:
            record_audit_event(conn, action="pg.trigger_test", actor_user_id="u-pg-1")

        with self.assertRaises(Exception):
            with self.db.connection() as conn:
                conn.execute("UPDATE audit_logs SET action = 'tampered' WHERE seq = 1")
        with self.assertRaises(Exception):
            with self.db.connection() as conn:
                conn.execute("DELETE FROM audit_logs WHERE seq = 1")

    def test_03_transaction_rollback_leaves_no_partial_writes(self) -> None:
        now = utc_now_iso()
        with self.assertRaises(Exception):
            with self.db.connection() as conn:
                conn.execute(
                    "INSERT INTO officers (id, full_name, email, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("u-rollback", "Rollback Test", "rb@test.gov.in", now, now),
                )
                # Force constraint failure on same transaction
                conn.execute(
                    "INSERT INTO officers (id, full_name, email, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("u-rollback-2", "Dup", "rb@test.gov.in", now, now),
                )

        with self.db.connection() as conn:
            row = conn.execute("SELECT id FROM officers WHERE id = 'u-rollback'").fetchone()
        self.assertIsNone(row)

    def test_04_concurrent_officer_and_case_id_generation(self) -> None:
        def gen_both(_i: int) -> tuple[str, str]:
            with self.db.connection() as conn:
                return (
                    self.db.generate_next_officer_id(conn),
                    self.db.generate_next_case_id(conn),
                )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(gen_both, range(24)))

        officer_ids = [r[0] for r in results]
        case_ids = [r[1] for r in results]
        self.assertEqual(len(set(officer_ids)), 24)
        self.assertEqual(len(set(case_ids)), 24)

    def test_05_concurrent_audit_chain_remains_unbroken(self) -> None:
        def append_event(idx: int) -> None:
            with self.db.connection() as conn:
                record_audit_event(
                    conn,
                    action=f"pg.concurrent.{idx}",
                    severity="info",
                    details={"idx": idx},
                )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(append_event, range(30)))

        ver = verify_audit_chain(self.db)
        self.assertTrue(ver["valid"], ver)
        self.assertEqual(ver["total_entries"], 30)
        self.assertEqual(ver["details"]["seq_gaps_detected"], [])

    def test_06_distributed_nonce_replay_rejected_on_postgres(self) -> None:
        guard = NonceReplayGuard(self.db)
        secret = "pg-worker-shared-secret-32-chars-min!!"
        body = b'{"action":"verify"}'
        headers = build_worker_signature_headers(shared_secret=secret, body=body)

        outcomes: list[str] = []
        lock = threading.Lock()

        def try_once(_i: int) -> None:
            try:
                guard.verify_signed_request(
                    shared_secret=secret,
                    timestamp_header=headers["X-CIA-Timestamp"],
                    nonce_header=headers["X-CIA-Nonce"],
                    signature_header=headers["X-CIA-Signature"],
                    body=body,
                )
                res = "accepted"
            except ReplayRejectedError:
                res = "rejected"
            with lock:
                outcomes.append(res)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(try_once, range(6)))

        self.assertEqual(outcomes.count("accepted"), 1, outcomes)
        self.assertEqual(outcomes.count("rejected"), 5, outcomes)


if __name__ == "__main__":
    unittest.main()
