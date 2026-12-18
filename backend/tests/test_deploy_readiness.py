"""Deployment Readiness, PostgreSQL Compatibility, Password Rotation & Live System Test Suite."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings
from app.database import MIGRATIONS_DIR, translate_qmark_to_pyformat
from app.main import create_app


class DeployReadinessTests(unittest.TestCase):
    def _make_client(self, *, outage: bool = False) -> tuple[TestClient, Settings]:
        settings = Settings(
            app_env="staging",
            database_url="sqlite:///:memory:",
            jwt_secret_key="super-secret-jwt-key-must-never-leak-in-system-test-output-12345",
            bootstrap_super_admin_email="nodal.admin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="InitialBootstrap!Secret2026",
            bootstrap_super_admin_name="Nodal Super Admin",
            abuseipdb_api_key="SECRET_ABUSE_KEY_DO_NOT_LEAK",
            hibp_api_key="SECRET_HIBP_KEY_DO_NOT_LEAK",
            rate_limit_auth_per_minute=200,
        )

        def handler(req: httpx.Request) -> httpx.Response:
            if outage:
                return httpx.Response(503, text="Upstream Down")
            url = str(req.url)
            if "rdap.org/domain/" in url:
                return httpx.Response(200, json={"ldhName": "example.com", "nameservers": [{"ldhName": "a.iana-servers.net"}]})
            if "dns.google/resolve" in url:
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "93.184.216.34"}]})
            if "crt.sh" in url:
                return httpx.Response(200, json=[{"id": 1, "issuer_name": "DigiCert", "name_value": "example.com"}])
            if "ipwho.is/" in url:
                return httpx.Response(200, json={"success": True, "city": "Norwell", "country": "US", "connection": {"asn": 15133, "isp": "Edgecast"}})
            if "rdap.org/ip/" in url or "rdap.arin.net/" in url:
                return httpx.Response(200, json={"handle": "NET-93-184-216-0", "name": "EDGECAST"})
            if "abuseipdb.com" in url:
                return httpx.Response(200, json={"data": {"abuseConfidenceScore": 0, "totalReports": 0}})
            if "haveibeenpwned.com" in url:
                return httpx.Response(404)
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        app = create_app(
            settings=settings,
            osint_http_client_factory=lambda: httpx.Client(transport=transport),
        )
        return TestClient(app), settings

    def test_01_postgres_sql_translation_and_migrations_present(self) -> None:
        self.assertEqual(
            translate_qmark_to_pyformat("SELECT * FROM officers WHERE email = ? AND note != '?' AND x LIKE ?"),
            "SELECT * FROM officers WHERE email = %s AND note != '?' AND x LIKE %s",
        )
        migs = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
        self.assertIn("001_phase1_foundation.sql", migs)
        self.assertIn("002_phase2_phase3_osint_and_monitoring.sql", migs)
        self.assertIn("003_password_rotation.sql", migs)

    def test_02_super_admin_mandatory_password_rotation(self) -> None:
        client, cfg = self._make_client()
        login = client.post(
            "/api/v1/auth/login",
            json={"email": cfg.bootstrap_super_admin_email, "password": cfg.bootstrap_super_admin_password},
        )
        self.assertEqual(login.status_code, 200)
        data = login.json()
        self.assertTrue(data["officer"]["must_rotate_password"])
        hdr = {"Authorization": f"Bearer {data['access_token']}"}

        rot = client.post(
            "/api/v1/auth/rotate-password",
            headers=hdr,
            json={
                "current_password": cfg.bootstrap_super_admin_password,
                "new_password": "RotatedStrong!AdminPass2026#",
            },
        )
        self.assertEqual(rot.status_code, 200, rot.text)
        self.assertFalse(rot.json()["must_rotate_password"])

        # Old password must no longer work; new password must work
        self.assertEqual(
            client.post("/api/v1/auth/login", json={"email": cfg.bootstrap_super_admin_email, "password": cfg.bootstrap_super_admin_password}).status_code,
            401,
        )
        self.assertEqual(
            client.post("/api/v1/auth/login", json={"email": cfg.bootstrap_super_admin_email, "password": "RotatedStrong!AdminPass2026#"}).status_code,
            200,
        )

    def test_03_live_system_test_13_checks_rbac_and_zero_secret_leak(self) -> None:
        client, cfg = self._make_client(outage=False)
        sa_tok = client.post(
            "/api/v1/auth/login",
            json={"email": cfg.bootstrap_super_admin_email, "password": cfg.bootstrap_super_admin_password},
        ).json()["access_token"]
        sa_hdr = {"Authorization": f"Bearer {sa_tok}"}

        # Non-admin officer must be blocked (403)
        u = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Regular Officer",
                "email": "io.diag@test.gov.in",
                "password": "OfficerStrong!Pass2026",
                "department": "Cyber Cell",
                "designation": "Inspector",
                "jurisdiction": "District",
            },
        ).json()
        client.post(
            f"/api/v1/admin/officers/{u['id']}/approve",
            headers=sa_hdr,
            json={"role": "investigating_officer", "verification_note": "Verified"},
        )
        io_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "io.diag@test.gov.in", "password": "OfficerStrong!Pass2026"},
        ).json()["access_token"]
        self.assertEqual(
            client.get("/api/v1/system-test/run-all", headers={"Authorization": f"Bearer {io_tok}"}).status_code,
            403,
        )

        # Admin runs all 13 checks
        res = client.get("/api/v1/system-test/run-all", headers=sa_hdr)
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.assertEqual(len(body["checks"]), 13)
        self.assertEqual(body["summary"]["FAIL"], 0)

        # Verify zero secret leakage anywhere in response
        raw_text = json.dumps(body)
        for secret in (cfg.jwt_secret_key, cfg.abuseipdb_api_key, cfg.hibp_api_key, cfg.bootstrap_super_admin_password):
            self.assertNotIn(secret, raw_text)

        # Individual check endpoint works
        single = client.get("/api/v1/system-test/check/audit_logging", headers=sa_hdr)
        self.assertEqual(single.status_code, 200)
        self.assertEqual(single.json()["status"], "PASS")

    def test_04_external_outage_does_not_fail_core_health(self) -> None:
        client, cfg = self._make_client(outage=True)
        sa_tok = client.post(
            "/api/v1/auth/login",
            json={"email": cfg.bootstrap_super_admin_email, "password": cfg.bootstrap_super_admin_password},
        ).json()["access_token"]
        sa_hdr = {"Authorization": f"Bearer {sa_tok}"}

        res = client.get("/api/v1/system-test/run-all", headers=sa_hdr).json()
        checks = {c["check_id"]: c for c in res["checks"]}
        self.assertEqual(checks["app_health"]["status"], "PASS")
        self.assertEqual(checks["backend_api"]["status"], "PASS")
        self.assertEqual(checks["audit_logging"]["status"], "PASS")
        self.assertEqual(checks["domain_intelligence"]["status"], "WARNING")
        self.assertNotEqual(res["overall_status"], "FAIL")

    def test_05_frontend_contains_live_system_test_and_rotation_ui(self) -> None:
        client, _ = self._make_client()
        html = client.get("/").text
        self.assertIn("CYBER INTEL AI — LIVE SYSTEM TEST", html)
        self.assertIn("RUN ALL SYSTEM TESTS", html)
        self.assertIn("/system-test/run-all", html)
        self.assertIn("/auth/rotate-password", html)


if __name__ == "__main__":
    unittest.main()
