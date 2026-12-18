"""Phase 4 — Comprehensive Audit Integrity & PostgreSQL Verification Tests.

Covers:
  1. New audit event creation with officer & case attribution
  2. Exact SHA-256 hash generation
  3. Valid chain verification & Live System Test audit check
  4. Detection of modified audit records (action, details, timestamp)
  5. Detection of missing or altered chain links
  6. Concurrent audit event handling (multi-threaded)
  7. PostgreSQL-specific behaviour (TIMESTAMPTZ -> datetime, timezones, pg_advisory_xact_lock, append-only trigger)
  8. Failed/rolled-back transaction handling
  9. Existing audit history preservation
 10. Admin-only RBAC on audit verification & Live System Test endpoints
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit import (
    AUDIT_CHAIN_ADVISORY_LOCK_KEY,
    GENESIS_HASH,
    _compute_entry_hash,
    normalize_audit_timestamp,
    record_audit_event,
    verify_audit_chain,
)
from app.config import Settings
from app.database import Database
from app.main import create_app


class AuditIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_file = Path(self._tmpdir.name) / "audit_test.db"
        self.settings = Settings(
            app_env="test",
            database_url=f"sqlite:///{self.db_file}",
            jwt_secret_key="test-audit-integrity-secret-key-at-least-32-chars",
            bootstrap_super_admin_email="superadmin@cyberintel.test",
            bootstrap_super_admin_password="TempBootstrap#Password2026!",
            bootstrap_super_admin_name="Test Super Admin",
        )
        self.app = create_app(settings=self.settings)
        self.db: Database = self.app.state.db
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _login(self, email: str, password: str) -> str:
        r = self.client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["access_token"]

    def _headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    # 1 & 2. New audit event creation + exact SHA-256 hash generation
    def test_01_new_audit_event_and_exact_sha256_hash(self) -> None:
        with self.db.connection() as conn:
            event_id = record_audit_event(
                conn,
                action="case.osint.executed",
                actor_user_id="usr-100",
                actor_officer_id="CIA-OFF-2026-000100",
                actor_role="investigating_officer",
                severity="info",
                target_type="case",
                target_id="CIA-CASE-2026-000042",
                ip_address="198.51.100.10",
                details={"target": "example.com", "module": "domain"},
            )

        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM audit_logs WHERE event_id = ?", (event_id,)
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["actor_officer_id"], "CIA-OFF-2026-000100")
            self.assertEqual(row["target_id"], "CIA-CASE-2026-000042")

            expected_canonical = json.dumps(
                {
                    "action": row["action"],
                    "actor_officer_id": row["actor_officer_id"],
                    "actor_role": row["actor_role"],
                    "actor_user_id": row["actor_user_id"],
                    "details_json": row["details_json"],
                    "event_id": row["event_id"],
                    "ip_address": row["ip_address"],
                    "prev_hash": row["prev_hash"],
                    "severity": row["severity"],
                    "target_id": row["target_id"],
                    "target_type": row["target_type"],
                    "timestamp": normalize_audit_timestamp(row["timestamp"]),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            expected_digest = hashlib.sha256(expected_canonical.encode("utf-8")).hexdigest()
            self.assertEqual(row["entry_hash"], expected_digest)

    # 3. Valid chain verification
    def test_02_valid_chain_verification(self) -> None:
        with self.db.connection() as conn:
            for i in range(5):
                record_audit_event(
                    conn,
                    action=f"test.step.{i}",
                    actor_role="admin",
                    details={"step": i},
                )
        res = verify_audit_chain(self.db)
        self.assertTrue(res["valid"], res)
        self.assertIsNone(res["broken_at_seq"])
        self.assertGreaterEqual(res["total_entries"], 6)

    # 4. Detection of modified audit records (including timestamp tampering)
    def test_03_detects_modified_audit_record_and_timestamp_tampering(self) -> None:
        with self.db.connection() as conn:
            record_audit_event(conn, action="test.tamper.target", details={"ok": True})

        # Simulate out-of-band DB compromise (bypassing trigger via raw sqlite3)
        raw = sqlite3.connect(str(self.db_file))
        try:
            raw.execute("DROP TRIGGER IF EXISTS trg_audit_no_update")
            raw.execute(
                "UPDATE audit_logs SET details_json = '{\"ok\":false}' WHERE action = 'test.tamper.target'"
            )
            raw.commit()
        finally:
            raw.close()

        res = verify_audit_chain(self.db)
        self.assertFalse(res["valid"])
        self.assertIsNotNone(res["broken_at_seq"])
        self.assertIn("Hash mismatch", res["detail"])

    # 5. Detection of missing or altered chain links
    def test_04_detects_missing_and_altered_chain_links(self) -> None:
        with self.db.connection() as conn:
            record_audit_event(conn, action="chain.link.1", details={"n": 1})
            record_audit_event(conn, action="chain.link.2", details={"n": 2})
            record_audit_event(conn, action="chain.link.3", details={"n": 3})

        # Delete middle entry out-of-band to break chain link
        raw = sqlite3.connect(str(self.db_file))
        try:
            raw.execute("DROP TRIGGER IF EXISTS trg_audit_no_delete")
            raw.execute("DELETE FROM audit_logs WHERE action = 'chain.link.2'")
            raw.commit()
        finally:
            raw.close()

        res = verify_audit_chain(self.db)
        self.assertFalse(res["valid"])
        self.assertIn("Broken prev_hash link", res["detail"])

    # 6. Concurrent audit event handling
    def test_05_concurrent_audit_event_handling(self) -> None:
        def _worker(idx: int) -> str:
            with self.db.connection() as conn:
                return record_audit_event(
                    conn,
                    action="test.concurrent",
                    actor_officer_id=f"CIA-OFF-2026-{idx:06d}",
                    details={"worker": idx},
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(_worker, range(24)))

        self.assertEqual(len(set(ids)), 24)
        res = verify_audit_chain(self.db)
        self.assertTrue(res["valid"], res)
        self.assertGreaterEqual(res["total_entries"], 25)

    # 7. PostgreSQL-specific timestamp & advisory lock behaviour (unit-level)
    def test_06_postgres_timestamp_normalization_and_advisory_lock(self) -> None:
        # UTC datetime vs non-UTC timezone datetime (e.g. Asia/Kolkata +05:30) representing same instant
        iso_str = "2026-12-18T10:15:30+00:00"
        dt_utc = datetime(2026, 12, 18, 10, 15, 30, tzinfo=timezone.utc)
        dt_ist = dt_utc.astimezone(timezone(timedelta(hours=5, minutes=30)))
        dt_tampered_us = datetime(2026, 12, 18, 10, 15, 30, 1, tzinfo=timezone.utc)

        self.assertEqual(normalize_audit_timestamp(iso_str), iso_str)
        self.assertEqual(normalize_audit_timestamp(dt_utc), iso_str)
        self.assertEqual(normalize_audit_timestamp(dt_ist), iso_str)
        self.assertNotEqual(normalize_audit_timestamp(dt_tampered_us), iso_str)

        common = dict(
            event_id="evt-1",
            actor_user_id="u-1",
            actor_officer_id="CIA-OFF-2026-000001",
            actor_role="super_admin",
            action="auth.login",
            severity="info",
            target_type="officer",
            target_id="u-1",
            ip_address="198.51.100.1",
            details_json="{}",
            prev_hash=GENESIS_HASH,
        )
        h_str = _compute_entry_hash(timestamp=iso_str, **common)
        h_utc = _compute_entry_hash(timestamp=dt_utc, **common)
        h_ist = _compute_entry_hash(timestamp=dt_ist, **common)
        h_tampered = _compute_entry_hash(timestamp=dt_tampered_us, **common)
        self.assertEqual(h_str, h_utc)
        self.assertEqual(h_str, h_ist)
        self.assertNotEqual(h_str, h_tampered)

        # Verify record_audit_event acquires pg_advisory_xact_lock on PostgreSQL connections
        executed: list[tuple[str, tuple]] = []

        class _FakePgCursor:
            def fetchone(self):
                return None

        class _FakePgConn:
            dialect = "postgresql"

            def execute(self, sql: str, params=()):
                executed.append((sql.strip(), tuple(params)))
                return _FakePgCursor()

        record_audit_event(_FakePgConn(), action="pg.lock.check")
        self.assertEqual(executed[0][0], "SELECT pg_advisory_xact_lock(?)")
        self.assertEqual(executed[0][1], (AUDIT_CHAIN_ADVISORY_LOCK_KEY,))

    # 8. Failed transaction handling (rollback must not break chain)
    def test_07_failed_transaction_rollback_preserves_chain(self) -> None:
        with self.db.connection() as conn:
            record_audit_event(conn, action="tx.before_failure", details={"ok": 1})

        with self.assertRaises(RuntimeError):
            with self.db.connection() as conn:
                record_audit_event(conn, action="tx.should_rollback", details={"ok": 0})
                raise RuntimeError("Simulated mid-transaction failure")

        with self.db.connection() as conn:
            record_audit_event(conn, action="tx.after_failure", details={"ok": 2})

        res = verify_audit_chain(self.db)
        self.assertTrue(res["valid"], res)
        with self.db.connection() as conn:
            rolled = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'tx.should_rollback'"
            ).fetchone()["c"]
        self.assertEqual(rolled, 0)

    # 9. Existing audit history preservation
    def test_08_existing_audit_history_preserved_untouched(self) -> None:
        with self.db.connection() as conn:
            before = conn.execute(
                "SELECT seq, event_id, entry_hash FROM audit_logs ORDER BY seq ASC"
            ).fetchall()
            before_snapshot = [(r["seq"], r["event_id"], r["entry_hash"]) for r in before]
            record_audit_event(conn, action="history.append", details={"keep": True})
            after = conn.execute(
                "SELECT seq, event_id, entry_hash FROM audit_logs ORDER BY seq ASC"
            ).fetchall()
            after_prefix = [(r["seq"], r["event_id"], r["entry_hash"]) for r in after[: len(before_snapshot)]]

        self.assertEqual(before_snapshot, after_prefix)
        self.assertEqual(len(after), len(before) + 1)
        self.assertTrue(verify_audit_chain(self.db)["valid"])

    # 10. Admin-only access to audit verification & Live System Test
    def test_09_admin_only_access_to_audit_verification(self) -> None:
        # Unauthenticated denied
        r_unauth = self.client.get("/api/v1/admin/audit-logs/verify")
        self.assertEqual(r_unauth.status_code, 401)
        r_sys_unauth = self.client.get("/api/v1/system-test/check/audit_logging")
        self.assertEqual(r_sys_unauth.status_code, 401)

        # Super Admin allowed
        sa_token = self._login("superadmin@cyberintel.test", "TempBootstrap#Password2026!")
        r_sa = self.client.get("/api/v1/admin/audit-logs/verify", headers=self._headers(sa_token))
        self.assertEqual(r_sa.status_code, 200)
        self.assertTrue(r_sa.json()["valid"])

        r_sys = self.client.get(
            "/api/v1/system-test/check/audit_logging", headers=self._headers(sa_token)
        )
        self.assertEqual(r_sys.status_code, 200)
        self.assertEqual(r_sys.json()["status"], "PASS")

        # Register & approve an Investigating Officer -> must be denied (403)
        reg = self.client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Inspector AuditCheck",
                "email": "officer.audit@cyberintel.test",
                "password": "OfficerStrong#Password2026!",
                "department": "Cyber Cell",
                "designation": "Inspector",
                "jurisdiction": "Test State",
            },
        )
        self.assertEqual(reg.status_code, 201)
        reg_data = reg.json()
        officer_uid = reg_data.get("id") or reg_data.get("officer", {}).get("id") or reg_data.get("user_id")
        app_r = self.client.post(
            f"/api/v1/admin/officers/{officer_uid}/approve",
            headers=self._headers(sa_token),
            json={"role": "investigating_officer", "verification_note": "Approved for RBAC audit test"},
        )
        self.assertEqual(app_r.status_code, 200)

        off_token = self._login("officer.audit@cyberintel.test", "OfficerStrong#Password2026!")
        r_off = self.client.get("/api/v1/admin/audit-logs/verify", headers=self._headers(off_token))
        self.assertEqual(r_off.status_code, 403)
        r_off_sys = self.client.get(
            "/api/v1/system-test/check/audit_logging", headers=self._headers(off_token)
        )
        self.assertEqual(r_off_sys.status_code, 403)


@unittest.skipUnless(
    bool(os.environ.get("TEST_POSTGRES_URL")),
    "Set TEST_POSTGRES_URL to execute live PostgreSQL audit integration tests.",
)
class LivePostgresAuditIntegrityTests(unittest.TestCase):
    """End-to-end tests against a real PostgreSQL database (TIMESTAMPTZ, triggers, advisory locks)."""

    def setUp(self) -> None:
        self.pg_url = os.environ["TEST_POSTGRES_URL"]
        self.db = Database(self.pg_url)
        self.db.init_schema()

    def test_pg_01_live_chain_concurrent_rollback_and_append_only(self) -> None:
        # 1. Sequential write & verify (verifies TIMESTAMPTZ -> datetime -> UTC ISO-8601)
        with self.db.connection() as conn:
            record_audit_event(
                conn,
                action="pg.live.init",
                actor_officer_id="CIA-OFF-2026-000001",
                actor_role="super_admin",
                target_type="system",
                target_id="pg-verify",
                details={"dialect": "postgresql"},
            )
        res1 = verify_audit_chain(self.db)
        self.assertTrue(res1["valid"], res1)

        # 2. Verify with non-UTC PostgreSQL session TimeZone (Asia/Kolkata)
        with self.db.connection() as conn:
            conn.execute("SET TIME ZONE 'Asia/Kolkata'")
            row = conn.execute("SELECT timestamp FROM audit_logs ORDER BY seq DESC LIMIT 1").fetchone()
            self.assertIsInstance(row["timestamp"], datetime)
            self.assertTrue(normalize_audit_timestamp(row["timestamp"]).endswith("+00:00"))

        # 3. Concurrent PostgreSQL transactions (tests pg_advisory_xact_lock serialization)
        def _pg_worker(i: int) -> str:
            with self.db.connection() as conn:
                return record_audit_event(
                    conn,
                    action="pg.live.concurrent",
                    actor_officer_id=f"CIA-OFF-2026-{i:06d}",
                    actor_role="investigating_officer",
                    details={"idx": i},
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(_pg_worker, range(20)))
        self.assertEqual(len(set(ids)), 20)
        res2 = verify_audit_chain(self.db)
        self.assertTrue(res2["valid"], res2)

        # 4. Rolled-back PostgreSQL transaction must not break chain or leak advisory lock
        with self.assertRaises(RuntimeError):
            with self.db.connection() as conn:
                record_audit_event(conn, action="pg.live.rolled_back", details={"fail": True})
                raise RuntimeError("Simulated PG transaction failure")

        with self.db.connection() as conn:
            record_audit_event(conn, action="pg.live.after_rollback", details={"ok": True})
        res3 = verify_audit_chain(self.db)
        self.assertTrue(res3["valid"], res3)

        # 5. Append-only PostgreSQL trigger blocks UPDATE and DELETE
        import psycopg

        with self.assertRaises(psycopg.errors.RaiseException):
            with self.db.connection() as conn:
                conn.execute("UPDATE audit_logs SET action = 'tampered' WHERE seq = 1")

        with self.assertRaises(psycopg.errors.RaiseException):
            with self.db.connection() as conn:
                conn.execute("DELETE FROM audit_logs WHERE seq = 1")

    def test_pg_02_fastapi_live_system_test_audit_pass_on_postgres(self) -> None:
        settings = Settings(
            app_env="test",
            database_url=self.pg_url,
            jwt_secret_key="test-pg-live-secret-key-at-least-32-characters-long",
            bootstrap_super_admin_email="pgadmin@cyberintel.test",
            bootstrap_super_admin_password="PgBootstrap#Password2026!",
            bootstrap_super_admin_name="PG Super Admin",
        )
        app = create_app(settings=settings)
        client = TestClient(app)

        login_r = client.post(
            "/api/v1/auth/login",
            json={
                "email": "pgadmin@cyberintel.test",
                "password": "PgBootstrap#Password2026!",
            },
        )
        self.assertEqual(login_r.status_code, 200, login_r.text)
        token = login_r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Verify /admin/audit-logs/verify
        v_r = client.get("/api/v1/admin/audit-logs/verify", headers=headers)
        self.assertEqual(v_r.status_code, 200, v_r.text)
        self.assertTrue(v_r.json()["valid"], v_r.json())

        # Verify /system-test/check/audit_logging -> PASS on real PostgreSQL
        sys_r = client.get("/api/v1/system-test/check/audit_logging", headers=headers)
        self.assertEqual(sys_r.status_code, 200, sys_r.text)
        self.assertEqual(sys_r.json()["status"], "PASS", sys_r.json())
        self.assertTrue(sys_r.json()["response"]["valid"])

        # Verify /system-test/check/database_connection -> PASS with postgresql dialect
        db_r = client.get("/api/v1/system-test/check/database_connection", headers=headers)
        self.assertEqual(db_r.status_code, 200, db_r.text)
        self.assertEqual(db_r.json()["status"], "PASS", db_r.json())
        self.assertEqual(db_r.json()["response"]["dialect"], "postgresql")

        # Verify /system-test/check/external_providers stays NOT_CONFIGURED (never faked)
        ext_r = client.get("/api/v1/system-test/check/external_providers", headers=headers)
        self.assertEqual(ext_r.status_code, 200, ext_r.text)
        self.assertEqual(ext_r.json()["status"], "NOT_CONFIGURED", ext_r.json())
