"""Pre-Cutover Hardening Tests (Migration Tracking, Case ID Counters, Strict Bootstrap).

Covers:
  1. No hardcoded BOOTSTRAP_SUPER_ADMIN_PASSWORD fallback in Settings
  2. Empty DB fails safely & clearly when BOOTSTRAP_SUPER_ADMIN_PASSWORD is missing/invalid
  3. Already-bootstrapped DB restarts cleanly without BOOTSTRAP_SUPER_ADMIN_PASSWORD (and no duplicate audit events)
  4. Live PostgreSQL 15:
     - schema_migrations records all 4 migrations (001-004) with SHA-256 & applied_at
     - Repeated init_schema() skips already-applied migrations
     - Checksum mismatch halts init_schema() with RuntimeError
     - Concurrent init_schema() across threads serializes safely via pg_advisory_xact_lock
     - case_id_counters table exists and generates unique year-based Case IDs (sequential + concurrent + API)
"""

from __future__ import annotations

import concurrent.futures
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit import verify_audit_chain
from app.config import Settings
from app.database import Database, MIGRATIONS_DIR, _strip_outer_transaction
from app.main import create_app


class BootstrapAndMigrationUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_file = Path(self._tmpdir.name) / "hardening.db"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_01_no_hardcoded_bootstrap_password_default(self) -> None:
        prev = os.environ.pop("BOOTSTRAP_SUPER_ADMIN_PASSWORD", None)
        try:
            cfg = Settings()
            self.assertEqual(cfg.bootstrap_super_admin_password, "")
        finally:
            if prev is not None:
                os.environ["BOOTSTRAP_SUPER_ADMIN_PASSWORD"] = prev

    def test_02_empty_db_fails_clearly_without_valid_bootstrap_password(self) -> None:
        for bad_pwd in ("", "   ", "short123", "REPLACE_WITH_STRONG_PASSWORD"):
            db_path = Path(self._tmpdir.name) / f"empty_{abs(hash(bad_pwd))}.db"
            cfg = Settings(
                app_env="staging",
                database_url=f"sqlite:///{db_path}",
                jwt_secret_key="test-secret-key-at-least-32-characters-long",
                bootstrap_super_admin_email="superadmin@cyberintel.test",
                bootstrap_super_admin_password=bad_pwd,
            )
            with self.assertRaises(RuntimeError) as ctx:
                create_app(settings=cfg)
            self.assertIn("BOOTSTRAP_SUPER_ADMIN_PASSWORD", str(ctx.exception))

    def test_03_bootstrapped_db_restarts_cleanly_without_bootstrap_password(self) -> None:
        # Initial boot with valid bootstrap password
        cfg_init = Settings(
            app_env="staging",
            database_url=f"sqlite:///{self.db_file}",
            jwt_secret_key="test-secret-key-at-least-32-characters-long",
            bootstrap_super_admin_email="superadmin@cyberintel.test",
            bootstrap_super_admin_password="InitialOneTime#Password2026!",
        )
        app1 = create_app(settings=cfg_init)
        with app1.state.db.connection() as conn:
            sa_count_1 = conn.execute(
                "SELECT COUNT(*) AS c FROM officers WHERE role = 'super_admin'"
            ).fetchone()["c"]
            boot_audit_1 = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'system.bootstrap_super_admin'"
            ).fetchone()["c"]
        self.assertEqual(sa_count_1, 1)
        self.assertEqual(boot_audit_1, 1)

        # Simulated Render restart AFTER removing BOOTSTRAP_SUPER_ADMIN_PASSWORD
        cfg_restart = Settings(
            app_env="staging",
            database_url=f"sqlite:///{self.db_file}",
            jwt_secret_key="test-secret-key-at-least-32-characters-long",
            bootstrap_super_admin_email="superadmin@cyberintel.test",
            bootstrap_super_admin_password="",
        )
        app2 = create_app(settings=cfg_restart)
        with app2.state.db.connection() as conn:
            sa_count_2 = conn.execute(
                "SELECT COUNT(*) AS c FROM officers WHERE role = 'super_admin'"
            ).fetchone()["c"]
            boot_audit_2 = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'system.bootstrap_super_admin'"
            ).fetchone()["c"]
        self.assertEqual(sa_count_2, 1)
        self.assertEqual(boot_audit_2, 1)
        self.assertTrue(verify_audit_chain(app2.state.db)["valid"])

    def test_04_migration_004_present_and_strip_outer_tx_helper(self) -> None:
        m004 = MIGRATIONS_DIR / "004_case_id_counters.sql"
        self.assertTrue(m004.exists(), "004_case_id_counters.sql must exist")
        raw = m004.read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS case_id_counters", raw)
        stripped = _strip_outer_transaction(raw)
        self.assertNotIn("BEGIN;", stripped.upper())
        self.assertNotIn("COMMIT;", stripped.upper())
        self.assertIn("CREATE TABLE IF NOT EXISTS case_id_counters", stripped)


@unittest.skipUnless(
    bool(os.environ.get("TEST_POSTGRES_HARDENING_URL")),
    "Set TEST_POSTGRES_HARDENING_URL to run live PostgreSQL 15 hardening integration tests.",
)
class LivePostgresHardeningTests(unittest.TestCase):
    """Live PostgreSQL 15 integration tests for migration tracking, concurrency, case IDs, and bootstrap."""

    def setUp(self) -> None:
        self.pg_url = os.environ["TEST_POSTGRES_HARDENING_URL"]
        self.db = Database(self.pg_url)

    def test_pg_01_concurrent_init_schema_and_migration_tracking(self) -> None:
        # 6 concurrent init_schema() calls on a brand-new empty PostgreSQL 15 DB
        def _run_init(_: int) -> bool:
            Database(self.pg_url).init_schema()
            return True

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_run_init, range(6)))
        self.assertEqual(results, [True] * 6)

        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT filename, sha256, applied_at FROM schema_migrations ORDER BY filename ASC"
            ).fetchall()
        expected_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
        self.assertEqual([r["filename"] for r in rows], expected_files)
        self.assertIn("004_case_id_counters.sql", [r["filename"] for r in rows])
        first_applied_at = {r["filename"]: r["applied_at"] for r in rows}

        # Repeated init_schema() skips already-applied migrations (timestamps unchanged)
        self.db.init_schema()
        with self.db.connection() as conn:
            rows2 = conn.execute(
                "SELECT filename, applied_at FROM schema_migrations ORDER BY filename ASC"
            ).fetchall()
        self.assertEqual({r["filename"]: r["applied_at"] for r in rows2}, first_applied_at)

    def test_pg_02_case_id_counters_sequential_concurrent_and_api(self) -> None:
        self.db.init_schema()
        year = datetime.now(timezone.utc).year

        def _gen_id(_: int) -> str:
            with self.db.connection() as conn:
                return self.db.generate_next_case_id(conn)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(_gen_id, range(10)))

        self.assertEqual(len(set(ids)), 10)
        for cid in ids:
            self.assertTrue(cid.startswith(f"CIA-CASE-{year}-"), cid)

        # End-to-end API case creation + bootstrap + restart without password on PostgreSQL 15
        cfg_boot = Settings(
            app_env="staging",
            database_url=self.pg_url,
            jwt_secret_key="pg-hardening-secret-key-at-least-32-characters-long",
            bootstrap_super_admin_email="pg.hardening@cyberintel.test",
            bootstrap_super_admin_password="PgHardening#Bootstrap2026!",
        )
        app1 = create_app(settings=cfg_boot)
        client = TestClient(app1)
        tok = client.post(
            "/api/v1/auth/login",
            json={
                "email": "pg.hardening@cyberintel.test",
                "password": "PgHardening#Bootstrap2026!",
            },
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        case_r = client.post(
            "/api/v1/investigations",
            headers=hdr,
            json={
                "case_reference": "FIR-2026-PG-001",
                "title": "PostgreSQL Case Counter Test",
                "lawful_purpose": "Verify case_id_counters migration on PostgreSQL",
                "identifier_type": "domain",
                "identifier_value": "example.com",
            },
        )
        self.assertEqual(case_r.status_code, 201, case_r.text)
        self.assertTrue(case_r.json()["case_id"].startswith(f"CIA-CASE-{year}-"))

        # Restart without BOOTSTRAP_SUPER_ADMIN_PASSWORD succeeds cleanly
        cfg_no_pwd = Settings(
            app_env="staging",
            database_url=self.pg_url,
            jwt_secret_key="pg-hardening-secret-key-at-least-32-characters-long",
            bootstrap_super_admin_email="pg.hardening@cyberintel.test",
            bootstrap_super_admin_password="",
        )
        app2 = create_app(settings=cfg_no_pwd)
        self.assertTrue(verify_audit_chain(app2.state.db)["valid"])

    def test_pg_03_checksum_mismatch_stops_safely(self) -> None:
        self.db.init_schema()
        with self.db.connection() as conn:
            conn.execute(
                "UPDATE schema_migrations SET sha256 = '0000000000000000' WHERE filename = '004_case_id_counters.sql'"
            )
        with self.assertRaises(RuntimeError) as ctx:
            self.db.init_schema()
        self.assertIn("Migration checksum mismatch", str(ctx.exception))
        self.assertIn("004_case_id_counters.sql", str(ctx.exception))
