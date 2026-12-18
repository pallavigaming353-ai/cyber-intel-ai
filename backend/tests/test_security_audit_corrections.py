"""Security Audit Regression Tests for CYBER INTEL AI.

Covers all corrections required by the Final Combined Implementation Audit:
  1. SSRF hardening (IPv4/IPv6 private, metadata, CGNAT, DNS rebinding via pinned IP,
     public hostname resolving to private IP, redirects to localhost/metadata, redirect
     chain limit > 3, unsupported schemes, disallowed ports).
  2. HQ Admin isolation & privilege escalation prevention (officer history blocked,
     unrestricted ADMIN/AUDITOR assignment blocked, custom permission injection blocked,
     independent HQ admin operations preserved, Super Admin preserved).
  3. Case-free OSINT optional Case ID validation (nonexistent -> 404, cross-officer -> 403,
     own case -> 200, omitted -> 200).
  4. HQ inspection scope validation (empty officer_history/findings rejected, invalid
     date_range rejected, valid UTC date_range enforced, least-privilege requester-only
     grant access, UI date_from/date_to inputs present).
  5. PostgreSQL 15 live integration test for GET /api/v1/admin/overview TIMESTAMPTZ
     date filtering (replacing LIKE on TIMESTAMPTZ).
"""

from __future__ import annotations

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings
from app.main import create_app
from app.osint.base import SSRFBlockedError, safe_get_text, validate_public_http_url


class SSRFHardeningTests(unittest.TestCase):
    def test_01_blocks_ipv4_ipv6_private_loopback_metadata_and_cgnat(self) -> None:
        blocked_urls = [
            "http://127.0.0.1/",
            "http://localhost/",
            "http://10.0.0.5/",
            "http://172.16.10.2/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://internal.local/",
            "http://service.internal/",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFBlockedError):
                    validate_public_http_url(url)

    def test_02_blocks_unsupported_schemes_and_disallowed_ports(self) -> None:
        bad_urls = [
            "file:///etc/passwd",
            "ftp://public.example.com/file",
            "gopher://public.example.com/",
            "javascript:alert(1)",
            "http://public.example.com:6379/",
            "http://public.example.com:22/",
            "https://public.example.com:8443/",
            "http://public.example.com:8080/",
            "http://user:pass@public.example.com/",
        ]
        resolver = lambda host, port: ["93.184.216.34"]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFBlockedError):
                    validate_public_http_url(url, resolver=resolver)

    def test_03_blocks_public_hostname_resolving_to_private_ipv4_or_ipv6(self) -> None:
        with self.assertRaises(SSRFBlockedError):
            validate_public_http_url(
                "https://evil-public.example.com/",
                resolver=lambda host, port: ["93.184.216.34", "169.254.169.254"],
            )
        with self.assertRaises(SSRFBlockedError):
            validate_public_http_url(
                "https://evil-v6.example.com/",
                resolver=lambda host, port: ["2606:4700:10::6814:179a", "fe80::1"],
            )

    def test_04_dns_rebinding_uses_pinned_validated_ip_with_single_resolution(self) -> None:
        calls: list[str] = []
        requested_urls: list[str] = []
        requested_hosts: list[str] = []

        def rebinding_resolver(host: str, port: int) -> list[str]:
            calls.append(host)
            # First lookup returns public IP; any hypothetical second lookup returns loopback
            return ["93.184.216.34"] if len(calls) == 1 else ["127.0.0.1"]

        def transport_handler(request: httpx.Request) -> httpx.Response:
            requested_urls.append(str(request.url))
            requested_hosts.append(request.headers.get("host", ""))
            return httpx.Response(200, text="<html><title>Pinned OK</title></html>")

        with httpx.Client(transport=httpx.MockTransport(transport_handler), follow_redirects=False) as client:
            outcome, payload, err = safe_get_text(
                client,
                "https://rebind.attacker.example/check",
                dns_resolver=rebinding_resolver,
            )

        self.assertEqual(outcome, "ok", err)
        self.assertEqual(len(calls), 1, "DNS must be resolved strictly once per hop")
        self.assertEqual(requested_urls, ["https://93.184.216.34/check"])
        self.assertEqual(requested_hosts, ["rebind.attacker.example"])
        self.assertEqual(payload["final_url"], "https://rebind.attacker.example/check")

    def test_05_blocks_redirects_to_localhost_metadata_and_long_chains(self) -> None:
        hit_urls: list[str] = []

        def redirect_handler(request: httpx.Request) -> httpx.Response:
            hit_urls.append(str(request.url))
            path = request.url.path
            if path == "/to-localhost":
                return httpx.Response(302, headers={"location": "http://127.0.0.1/secret"})
            if path == "/to-metadata":
                return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
            if path.startswith("/hop-"):
                hop_n = int(path.split("-")[1])
                return httpx.Response(302, headers={"location": f"https://chain.example.com/hop-{hop_n + 1}"})
            if path == "/valid-1":
                return httpx.Response(302, headers={"location": "https://chain.example.com/valid-2"})
            if path == "/valid-2":
                return httpx.Response(200, text="<html><title>Safe Redirect</title></html>")
            return httpx.Response(404)

        public_resolver = lambda host, port: ["93.184.216.34"]
        with httpx.Client(transport=httpx.MockTransport(redirect_handler), follow_redirects=False) as client:
            # 1. Redirect to localhost must be blocked BEFORE sending second request
            hit_urls.clear()
            out1, _, err1 = safe_get_text(client, "https://pub.example.com/to-localhost", dns_resolver=public_resolver)
            self.assertEqual(out1, "ssrf_blocked")
            self.assertIn("127.0.0.1", err1 or "")
            self.assertEqual(len(hit_urls), 1)

            # 2. Redirect to cloud metadata must be blocked BEFORE sending second request
            hit_urls.clear()
            out2, _, err2 = safe_get_text(client, "https://pub.example.com/to-metadata", dns_resolver=public_resolver)
            self.assertEqual(out2, "ssrf_blocked")
            self.assertIn("169.254.169.254", err2 or "")
            self.assertEqual(len(hit_urls), 1)

            # 3. Redirect chain exceeding 3 hops must be blocked
            hit_urls.clear()
            out3, _, err3 = safe_get_text(client, "https://chain.example.com/hop-1", dns_resolver=public_resolver)
            self.assertEqual(out3, "ssrf_blocked")
            self.assertIn("Redirect limit", err3 or "")
            self.assertEqual(len(hit_urls), 4)  # initial + 3 hops max

            # 4. Valid 1-hop public redirect succeeds
            hit_urls.clear()
            out4, pay4, err4 = safe_get_text(client, "https://chain.example.com/valid-1", dns_resolver=public_resolver)
            self.assertEqual(out4, "ok", err4)
            self.assertEqual(pay4["final_url"], "https://chain.example.com/valid-2")


class HQIsolationCaseIdAndScopeTests(unittest.TestCase):
    def _build_app(self, database_url: str = "sqlite:///:memory:") -> tuple[TestClient, Settings, object]:
        settings = Settings(
            app_env="testing",
            database_url=database_url,
            jwt_secret_key="test-audit-corrections-secret-key-at-least-32-bytes-9999",
            bootstrap_super_admin_email="superadmin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="SuperAdmin!AuditFix2026",
            bootstrap_super_admin_name="Nodal Super Admin",
            rate_limit_auth_per_minute=500,
            osint_rate_limit_per_minute=100,
            osint_burst_alert_threshold=50,
        )

        def mock_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "93.184.216.34"}]})

        transport = httpx.MockTransport(mock_handler)
        app = create_app(
            settings=settings,
            osint_http_client_factory=lambda: httpx.Client(transport=transport, follow_redirects=False),
        )
        return TestClient(app), settings, app

    def _login(self, client: TestClient, email: str, password: str) -> dict[str, str]:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def _register(self, client: TestClient, email: str) -> str:
        r = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": f"User {email.split('@')[0]}",
                "email": email,
                "password": "StrongOfficer!Pass2026",
                "department": "Cyber Unit",
                "designation": "Officer",
                "jurisdiction": "Test State",
            },
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["id"]

    def test_01_hq_admin_cannot_bypass_cell_isolation_or_escalate_privileges(self) -> None:
        client, cfg, _ = self._build_app()
        sa_hdr = self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)

        # Create HQ Admin + Officer
        hq_uid = self._register(client, "hq1@cyberintel.gov.in")
        self.assertEqual(
            client.post(f"/api/v1/admin/officers/{hq_uid}/approve", headers=sa_hdr, json={"role": "hq_admin", "verification_note": "HQ verified"}).status_code,
            200,
        )
        hq_hdr = self._login(client, "hq1@cyberintel.gov.in", "StrongOfficer!Pass2026")

        # HQ Admin independently creates a cell and approves a regular investigating_officer
        self.assertEqual(
            client.post("/api/v1/hq/cells", headers=hq_hdr, json={"cell_id": "CELL-A", "cell_name": "Cell Alpha", "jurisdiction": "Zone A"}).status_code,
            201,
        )
        io_uid = self._register(client, "io1@cyberintel.gov.in")
        appr_ok = client.post(
            f"/api/v1/admin/officers/{io_uid}/approve",
            headers=hq_hdr,
            json={"role": "investigating_officer", "cyber_cell_id": "CELL-A", "verification_note": "Approved by HQ"},
        )
        self.assertEqual(appr_ok.status_code, 200, appr_ok.text)
        self.assertEqual(appr_ok.json()["cyber_cell_id"], "CELL-A")

        # 1. HQ Admin MUST be blocked from GET /api/v1/admin/officers/{user_id}/history (no unrestricted cell access)
        hist_hq = client.get(f"/api/v1/admin/officers/{io_uid}/history", headers=hq_hdr)
        self.assertEqual(hist_hq.status_code, 403)
        # Super Admin still has access
        self.assertEqual(client.get(f"/api/v1/admin/officers/{io_uid}/history", headers=sa_hdr).status_code, 200)

        # 2. HQ Admin MUST be blocked from approving as admin, auditor, or super_admin
        pending_uid = self._register(client, "colluder@cyberintel.gov.in")
        for forbidden_role in ("admin", "auditor", "super_admin"):
            r = client.post(
                f"/api/v1/admin/officers/{pending_uid}/approve",
                headers=hq_hdr,
                json={"role": forbidden_role, "verification_note": "Escalation attempt"},
            )
            self.assertEqual(r.status_code, 403, f"Expected 403 for role={forbidden_role}")

        # 3. HQ Admin MUST be blocked from injecting custom_permissions on approve or permissions on role update
        r_perm_app = client.post(
            f"/api/v1/admin/officers/{pending_uid}/approve",
            headers=hq_hdr,
            json={
                "role": "investigating_officer",
                "custom_permissions": ["investigations:read_all"],
                "verification_note": "Permission injection attempt",
            },
        )
        self.assertEqual(r_perm_app.status_code, 403)

        r_perm_upd = client.patch(
            f"/api/v1/admin/officers/{io_uid}/role",
            headers=hq_hdr,
            json={
                "role": "investigating_officer",
                "permissions": ["investigations:read_all", "cell:searches:read_own_cell"],
                "reason": "Permission injection attempt",
            },
        )
        self.assertEqual(r_perm_upd.status_code, 403)

        r_role_esc = client.patch(
            f"/api/v1/admin/officers/{io_uid}/role",
            headers=hq_hdr,
            json={"role": "admin", "reason": "Role escalation attempt"},
        )
        self.assertEqual(r_role_esc.status_code, 403)

    def test_02_direct_osint_search_optional_case_id_validation(self) -> None:
        client, cfg, _ = self._build_app()
        sa_hdr = self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)

        u1 = self._register(client, "io.case1@cyberintel.gov.in")
        u2 = self._register(client, "io.case2@cyberintel.gov.in")
        client.post(f"/api/v1/admin/officers/{u1}/approve", headers=sa_hdr, json={"role": "investigating_officer", "verification_note": "Verified Officer 1"})
        client.post(f"/api/v1/admin/officers/{u2}/approve", headers=sa_hdr, json={"role": "investigating_officer", "verification_note": "Verified Officer 2"})
        hdr1 = self._login(client, "io.case1@cyberintel.gov.in", "StrongOfficer!Pass2026")
        hdr2 = self._login(client, "io.case2@cyberintel.gov.in", "StrongOfficer!Pass2026")

        # Officer 1 opens a case
        c1 = client.post(
            "/api/v1/investigations",
            headers=hdr1,
            json={
                "case_reference": "FIR-CASEID-01",
                "title": "Officer 1 Case",
                "lawful_purpose": "Authorised investigation for case linkage test.",
                "identifier_type": "phone",
                "identifier_value": "+919800000011",
            },
        ).json()["case_id"]

        # 1. Case-free search (no case_id) works
        r_free = client.post("/api/v1/osint/search", headers=hdr1, json={"module": "phone", "identifier_value": "+919800000011"})
        self.assertEqual(r_free.status_code, 200)

        # 2. Nonexistent case_id returns 404 (never 500)
        r_missing = client.post(
            "/api/v1/osint/search",
            headers=hdr1,
            json={"module": "phone", "identifier_value": "+919800000011", "case_id": "CIA-CASE-2026-999999"},
        )
        self.assertEqual(r_missing.status_code, 404)

        # 3. Cross-officer case_id returns 403
        r_cross = client.post(
            "/api/v1/osint/search",
            headers=hdr2,
            json={"module": "phone", "identifier_value": "+919800000011", "case_id": c1},
        )
        self.assertEqual(r_cross.status_code, 403)

        # 4. Officer's own valid case_id succeeds
        r_own = client.post(
            "/api/v1/osint/search",
            headers=hdr1,
            json={"module": "phone", "identifier_value": "+919800000011", "case_id": c1},
        )
        self.assertEqual(r_own.status_code, 200)

    def test_03_inspection_scope_validation_date_range_and_requester_least_privilege(self) -> None:
        client, cfg, app = self._build_app()
        sa_hdr = self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)

        hq1_uid = self._register(client, "hq.req1@cyberintel.gov.in")
        hq2_uid = self._register(client, "hq.req2@cyberintel.gov.in")
        ca_uid = self._register(client, "ca.scope@cyberintel.gov.in")
        io_uid = self._register(client, "io.scope@cyberintel.gov.in")
        for uid, role in [(hq1_uid, "hq_admin"), (hq2_uid, "hq_admin"), (ca_uid, "investigating_officer"), (io_uid, "investigating_officer")]:
            client.post(f"/api/v1/admin/officers/{uid}/approve", headers=sa_hdr, json={"role": role, "verification_note": "Verified"})

        hq1_hdr = self._login(client, "hq.req1@cyberintel.gov.in", "StrongOfficer!Pass2026")
        hq2_hdr = self._login(client, "hq.req2@cyberintel.gov.in", "StrongOfficer!Pass2026")
        io_hdr = self._login(client, "io.scope@cyberintel.gov.in", "StrongOfficer!Pass2026")

        client.post("/api/v1/hq/cells", headers=hq1_hdr, json={"cell_id": "CELL-S1", "cell_name": "Scope Cell", "jurisdiction": "Test"})
        client.post(f"/api/v1/hq/officers/{ca_uid}/assign-cell", headers=hq1_hdr, json={"cyber_cell_id": "CELL-S1", "make_cell_admin": True})
        client.post(f"/api/v1/hq/officers/{io_uid}/assign-cell", headers=hq1_hdr, json={"cyber_cell_id": "CELL-S1"})
        ca_hdr = self._login(client, "ca.scope@cyberintel.gov.in", "StrongOfficer!Pass2026")

        # Empty officer_history and empty findings MUST be rejected with 400
        self.assertEqual(
            client.post(
                "/api/v1/hq/inspection-requests",
                headers=hq1_hdr,
                json={
                    "target_cell_id": "CELL-S1",
                    "purpose_category": "internal_audit",
                    "reason": "Empty officer_history scope must be rejected.",
                    "scope_type": "officer_history",
                    "officer_ids": [],
                    "requested_duration_hours": 12,
                },
            ).status_code,
            400,
        )
        self.assertEqual(
            client.post(
                "/api/v1/hq/inspection-requests",
                headers=hq1_hdr,
                json={
                    "target_cell_id": "CELL-S1",
                    "purpose_category": "internal_audit",
                    "reason": "Empty findings scope must be rejected.",
                    "scope_type": "findings",
                    "requested_duration_hours": 12,
                },
            ).status_code,
            400,
        )
        # Reversed date_range (date_from > date_to) MUST be rejected with 400
        self.assertEqual(
            client.post(
                "/api/v1/hq/inspection-requests",
                headers=hq1_hdr,
                json={
                    "target_cell_id": "CELL-S1",
                    "purpose_category": "compliance_review",
                    "reason": "Reversed date range must be rejected.",
                    "scope_type": "date_range",
                    "date_from": "2026-12-18T12:00:00+00:00",
                    "date_to": "2026-12-18T08:00:00+00:00",
                    "requested_duration_hours": 12,
                },
            ).status_code,
            400,
        )

        # Create 2 searches and place one outside the approved date range
        s_old = client.post("/api/v1/osint/search", headers=io_hdr, json={"module": "phone", "identifier_value": "+919800000101"}).json()["search_id"]
        s_new = client.post("/api/v1/osint/search", headers=io_hdr, json={"module": "phone", "identifier_value": "+919800000102"}).json()["search_id"]
        old_ts = (datetime.now(timezone.utc) - timedelta(days=5)).replace(microsecond=0).isoformat()
        with app.state.db.connection() as conn:
            conn.execute("UPDATE osint_searches SET created_at = ? WHERE search_id = ?", (old_ts, s_old))

        df = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(microsecond=0).isoformat()
        dt = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(microsecond=0).isoformat()
        req = client.post(
            "/api/v1/hq/inspection-requests",
            headers=hq1_hdr,
            json={
                "target_cell_id": "CELL-S1",
                "purpose_category": "compliance_review",
                "reason": "Date range inspection for today's searches only.",
                "scope_type": "date_range",
                "date_from": df,
                "date_to": dt,
                "requested_duration_hours": 6,
            },
        )
        self.assertEqual(req.status_code, 201, req.text)
        req_id = req.json()["request_id"]
        self.assertEqual(
            client.post(f"/api/v1/cell/inspection-requests/{req_id}/approve", headers=ca_hdr, json={"decision_note": "Approved date range"}).status_code,
            200,
        )

        # Requesting HQ Admin receives ONLY s_new (s_old excluded by date_range)
        view_hq1 = client.get(f"/api/v1/hq/inspection-requests/{req_id}/records", headers=hq1_hdr)
        self.assertEqual(view_hq1.status_code, 200, view_hq1.text)
        returned_ids = [r["search_id"] for r in view_hq1.json()["records"]]
        self.assertEqual(returned_ids, [s_new])
        self.assertNotIn(s_old, returned_ids)

        # Least-privilege: a DIFFERENT HQ Admin (hq2) cannot access hq1's approved grant -> 403
        view_hq2 = client.get(f"/api/v1/hq/inspection-requests/{req_id}/records", headers=hq2_hdr)
        self.assertEqual(view_hq2.status_code, 403)

        # UI contains date_from and date_to inputs
        ui_html = client.get("/").text
        self.assertIn("insp-date-from", ui_html)
        self.assertIn("insp-date-to", ui_html)


class LivePostgresAdminOverviewTests(unittest.TestCase):
    def test_pg_admin_overview_timestamptz_date_filter(self) -> None:
        pg_url = os.environ.get("TEST_POSTGRES_OVERVIEW_URL", "").strip()
        if not pg_url:
            self.skipTest("Set TEST_POSTGRES_OVERVIEW_URL to run live PostgreSQL admin overview test.")

        helper = HQIsolationCaseIdAndScopeTests()
        client, cfg, _ = helper._build_app(database_url=pg_url)
        sa_hdr = helper._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)

        # Must execute cleanly on PostgreSQL TIMESTAMPTZ without LIKE type error
        ov = client.get("/api/v1/admin/overview", headers=sa_hdr)
        self.assertEqual(ov.status_code, 200, ov.text)
        body = ov.json()
        self.assertIn("searches_today", body)
        self.assertGreaterEqual(body["searches_today"], 0)


if __name__ == "__main__":
    unittest.main()
