"""Phase 1 Unit & Integration Test Suite for CYBER INTEL AI.

Covers:
  - Health & security headers
  - Officer registration (pending state, no Officer ID, no intelligence access)
  - Google OAuth registration (strictly pending-gated, never auto-approves)
  - Self-escalation prevention & unauthorized access security alerts
  - Admin approval workflow & atomic sequential Officer ID generation (CIA-OFF-YYYY-NNNNNN)
  - Database-level Officer ID immutability enforcement
  - Case creation & case-level access control isolation
  - Read-only Auditor role enforcement
  - Account suspension & immediate session revocation
  - Tamper-evident SHA-256 audit log hash-chain integrity & tamper detection
"""

from __future__ import annotations

import sqlite3
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings
from app.main import create_app


def _fake_google_verifier(id_token: str, _client_id: str) -> dict[str, str]:
    if id_token == "valid-google-token-officer-b":
        return {
            "sub": "google-sub-synthetic-002",
            "email": "inspector.synthetic.b@police.test.gov.in",
            "name": "Inspector Synthetic B",
        }
    raise ValueError("Invalid Google token")


class CyberIntelPhase1Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(
            app_env="testing",
            database_url="sqlite:///:memory:",
            jwt_secret_key="test-only-secret-key-at-least-32-bytes-long-12345",
            bootstrap_super_admin_email="superadmin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="SuperAdmin!TestPassword2026",
            bootstrap_super_admin_name="Synthetic Nodal Super Admin",
            bootstrap_must_rotate_password=False,
            rate_limit_auth_per_minute=200,
        )
        self.app = create_app(
            settings=self.settings,
            google_verifier=_fake_google_verifier,
        )
        self.client = TestClient(self.app)
        self.year = datetime.now(timezone.utc).year

    def _login(self, email: str, password: str) -> dict:
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json()

    def _auth_header(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_01_health_and_security_headers(self) -> None:
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "ok")
        self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
        self.assertEqual(resp.headers["x-frame-options"], "DENY")

    def test_02_pending_officer_blocked_until_admin_approval(self) -> None:
        reg = self.client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Sub-Inspector Synthetic A",
                "email": "si.synthetic.a@police.test.gov.in",
                "password": "StrongOfficer!Pass2026",
                "department": "Cyber Crime Cell",
                "designation": "Sub-Inspector",
                "jurisdiction": "District North (Synthetic)",
            },
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        profile = reg.json()
        self.assertIsNone(profile["officer_id"])
        self.assertEqual(profile["account_status"], "pending")
        self.assertEqual(profile["permissions"], [])

        # Pending officer can sign in to view status, but is blocked from investigations & admin
        login_data = self._login("si.synthetic.a@police.test.gov.in", "StrongOfficer!Pass2026")
        token = login_data["access_token"]

        inv_resp = self.client.post(
            "/api/v1/investigations",
            headers=self._auth_header(token),
            json={
                "case_reference": "FIR-SYN-2026-001",
                "title": "Synthetic Phishing Probe",
                "lawful_purpose": "Authorised cybercrime inquiry under synthetic FIR.",
                "identifier_type": "domain",
                "identifier_value": "example-phish-test.invalid",
            },
        )
        self.assertEqual(inv_resp.status_code, 403)

        # Pending officer cannot self-approve
        self_approve = self.client.post(
            f"/api/v1/admin/officers/{profile['id']}/approve",
            headers=self._auth_header(token),
            json={
                "role": "super_admin",
                "verification_note": "Self approval attempt",
            },
        )
        self.assertEqual(self_approve.status_code, 403)

    def test_03_google_oauth_never_auto_grants_investigator_access(self) -> None:
        oauth_resp = self.client.post(
            "/api/v1/auth/oauth/google",
            json={
                "id_token": "valid-google-token-officer-b",
                "department": "State Cyber HQ",
                "designation": "Inspector",
                "jurisdiction": "Statewide (Synthetic)",
            },
        )
        self.assertEqual(oauth_resp.status_code, 200, oauth_resp.text)
        data = oauth_resp.json()
        self.assertIsNone(data["officer"]["officer_id"])
        self.assertEqual(data["officer"]["account_status"], "pending")
        self.assertEqual(data["officer"]["auth_provider"], "google")

        # Must NOT have intelligence access
        blocked = self.client.get(
            "/api/v1/investigations",
            headers=self._auth_header(data["access_token"]),
        )
        self.assertEqual(blocked.status_code, 403)

    def test_04_admin_approval_assigns_unique_immutable_officer_ids(self) -> None:
        admin_login = self._login(
            self.settings.bootstrap_super_admin_email,
            self.settings.bootstrap_super_admin_password,
        )
        admin_hdr = self._auth_header(admin_login["access_token"])
        # Super Admin gets 000001 on bootstrap
        self.assertEqual(
            admin_login["officer"]["officer_id"],
            f"CIA-OFF-{self.year}-000001",
        )

        # Register two synthetic officers
        u1 = self.client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Officer Synthetic One",
                "email": "officer1@police.test.gov.in",
                "password": "OfficerOne!Pass2026",
                "department": "Cyber Cell",
                "designation": "Inspector",
                "jurisdiction": "Zone A",
            },
        ).json()
        u2 = self.client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Auditor Synthetic Two",
                "email": "auditor2@police.test.gov.in",
                "password": "AuditorTwo!Pass2026",
                "department": "Internal Audit",
                "designation": "Compliance Auditor",
                "jurisdiction": "State HQ",
            },
        ).json()

        a1 = self.client.post(
            f"/api/v1/admin/officers/{u1['id']}/approve",
            headers=admin_hdr,
            json={
                "role": "investigating_officer",
                "verification_note": "Verified badge & official memo #SYN-101",
            },
        )
        self.assertEqual(a1.status_code, 200, a1.text)
        self.assertEqual(a1.json()["officer_id"], f"CIA-OFF-{self.year}-000002")

        a2 = self.client.post(
            f"/api/v1/admin/officers/{u2['id']}/approve",
            headers=admin_hdr,
            json={
                "role": "auditor",
                "verification_note": "Verified audit bureau credentials #SYN-102",
            },
        )
        self.assertEqual(a2.status_code, 200, a2.text)
        self.assertEqual(a2.json()["officer_id"], f"CIA-OFF-{self.year}-000003")

        # Database trigger must reject any direct attempt to mutate an assigned Officer ID
        with self.assertRaises(sqlite3.IntegrityError):
            with self.app.state.db.connection() as conn:
                conn.execute(
                    "UPDATE officers SET officer_id = ? WHERE id = ?",
                    (f"CIA-OFF-{self.year}-999999", u1["id"]),
                )

    def test_05_case_access_control_and_auditor_readonly(self) -> None:
        admin_hdr = self._auth_header(
            self._login(
                self.settings.bootstrap_super_admin_email,
                self.settings.bootstrap_super_admin_password,
            )["access_token"]
        )

        # Create & approve Officer 1, Officer 2, and Auditor
        def _mk_approved(email: str, role: str) -> tuple[str, dict[str, str]]:
            u = self.client.post(
                "/api/v1/auth/register",
                json={
                    "full_name": email.split("@")[0],
                    "email": email,
                    "password": "StrongTest!Password2026",
                    "department": "Cyber Unit",
                    "designation": "Officer",
                    "jurisdiction": "District",
                },
            ).json()
            self.client.post(
                f"/api/v1/admin/officers/{u['id']}/approve",
                headers=admin_hdr,
                json={"role": role, "verification_note": "Offline ID verified"},
            )
            tok = self._login(email, "StrongTest!Password2026")["access_token"]
            return u["id"], self._auth_header(tok)

        _, off1_hdr = _mk_approved("off1@police.test.gov.in", "investigating_officer")
        _, off2_hdr = _mk_approved("off2@police.test.gov.in", "investigating_officer")
        _, aud_hdr = _mk_approved("aud@police.test.gov.in", "auditor")

        # Officer 1 opens a case
        c_resp = self.client.post(
            "/api/v1/investigations",
            headers=off1_hdr,
            json={
                "case_reference": "FIR-SYN-2026-042",
                "title": "Synthetic Domain Fraud Inquiry",
                "lawful_purpose": "Authorised investigation of synthetic financial phishing domain.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-fraud-portal.invalid",
            },
        )
        self.assertEqual(c_resp.status_code, 201, c_resp.text)
        case_id = c_resp.json()["case_id"]

        # Officer 2 cannot view Officer 1's unshared case
        self.assertEqual(
            self.client.get(f"/api/v1/investigations/{case_id}", headers=off2_hdr).status_code,
            403,
        )

        # Auditor can read cases and audit logs, but CANNOT create investigations
        self.assertEqual(
            self.client.get(f"/api/v1/investigations/{case_id}", headers=aud_hdr).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/investigations",
                headers=aud_hdr,
                json={
                    "case_reference": "FIR-SYN-AUD",
                    "title": "Should Fail",
                    "lawful_purpose": "Auditor should never be able to open cases.",
                    "identifier_type": "email",
                    "identifier_value": "test@example.invalid",
                },
            ).status_code,
            403,
        )

    def test_06_suspend_and_immediate_session_revocation(self) -> None:
        admin_hdr = self._auth_header(
            self._login(
                self.settings.bootstrap_super_admin_email,
                self.settings.bootstrap_super_admin_password,
            )["access_token"]
        )
        u = self.client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Officer Suspend Test",
                "email": "suspend.test@police.test.gov.in",
                "password": "StrongTest!Password2026",
                "department": "Cyber Unit",
                "designation": "Inspector",
                "jurisdiction": "District",
            },
        ).json()
        self.client.post(
            f"/api/v1/admin/officers/{u['id']}/approve",
            headers=admin_hdr,
            json={"role": "investigating_officer", "verification_note": "Verified"},
        )
        off_hdr = self._auth_header(
            self._login("suspend.test@police.test.gov.in", "StrongTest!Password2026")["access_token"]
        )
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=off_hdr).status_code, 200)

        # Admin suspends officer -> active token must immediately fail with 401
        susp = self.client.post(
            f"/api/v1/admin/officers/{u['id']}/suspend",
            headers=admin_hdr,
            json={"reason": "Transferred out of Cyber Crime unit"},
        )
        self.assertEqual(susp.status_code, 200)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=off_hdr).status_code, 401)

    def test_07_tamper_evident_audit_log_chain_and_append_only_triggers(self) -> None:
        admin_hdr = self._auth_header(
            self._login(
                self.settings.bootstrap_super_admin_email,
                self.settings.bootstrap_super_admin_password,
            )["access_token"]
        )
        verify = self.client.get("/api/v1/admin/audit-logs/verify", headers=admin_hdr)
        self.assertEqual(verify.status_code, 200)
        self.assertTrue(verify.json()["valid"])
        self.assertGreaterEqual(verify.json()["total_entries"], 2)

        # Database triggers must prevent UPDATE and DELETE on audit_logs
        with self.assertRaises(sqlite3.IntegrityError):
            with self.app.state.db.connection() as conn:
                conn.execute("DELETE FROM audit_logs WHERE seq = 1")

        with self.assertRaises(sqlite3.IntegrityError):
            with self.app.state.db.connection() as conn:
                conn.execute("UPDATE audit_logs SET action = 'tampered' WHERE seq = 1")

        # Even if triggers were bypassed by a rogue DBA, hash-chain verification catches tampering
        with self.app.state.db.connection() as conn:
            conn.execute("DROP TRIGGER trg_audit_no_update")
            conn.execute("UPDATE audit_logs SET action = 'rogue.edit' WHERE seq = 1")

        verify_after = self.client.get("/api/v1/admin/audit-logs/verify", headers=admin_hdr)
        self.assertFalse(verify_after.json()["valid"])
        self.assertEqual(verify_after.json()["broken_at_seq"], 1)


if __name__ == "__main__":
    unittest.main()
