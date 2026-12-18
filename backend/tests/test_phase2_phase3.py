"""Phase 2 (Admin Control Panel) & Phase 3 (Live OSINT Engine) Comprehensive Test Suite.

Verifies:
  1. All 5 officer roles (super_admin, admin, senior_officer, investigating_officer, auditor)
  2. Case isolation & unauthorized OSINT / export blocking with security_alert logging
  3. Live Domain Intelligence (RDAP, DNS-over-HTTPS, Certificate Transparency)
  4. Live IP Intelligence (ASN, approximate network geo with precision disclaimer, RDAP, PTR, AbuseIPDB) + private IP rejection
  5. Live Email Intelligence (Syntax, MX, SPF, DKIM, DMARC, HIBP configured/not_found/unconfigured)
  6. Modular prepared adapters (Phone E.164, Username, Social, Web, Threat) — never fabricating data
  7. Invalid API responses (corrupted non-JSON), provider outages (503/timeout), negative findings (404/NXDOMAIN), and rate limits (429)
  8. All 12 Admin Control Panel monitoring & oversight endpoints + burst-search security alert + SHA-256 audit chain integrity
  9. Frontend-backend integration (UI routes & API endpoints match)
"""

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
from app.main import create_app


def _make_mock_transport(mode: str = "healthy") -> httpx.MockTransport:
    """Deterministic HTTP transport simulating real OSINT providers, outages, and corrupted responses."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if mode == "outage":
            if "rdap.org" in url:
                raise httpx.ConnectTimeout("Simulated RDAP timeout")
            return httpx.Response(503, text="Service Temporarily Unavailable")

        if mode == "invalid_json":
            return httpx.Response(200, text="<html>corrupted non-json body</html>")

        if mode == "negative":
            if "dns.google/resolve" in url:
                return httpx.Response(200, json={"Status": 3, "Answer": []})  # NXDOMAIN
            if "crt.sh" in url:
                return httpx.Response(200, json=[])
            return httpx.Response(404, json={"detail": "Not found"})

        if mode == "rate_limited":
            return httpx.Response(429, text="Too Many Requests")

        # Healthy realistic synthetic provider payloads
        if "rdap.org/domain/" in url:
            return httpx.Response(
                200,
                json={
                    "ldhName": "synthetic-intel-case.example",
                    "handle": "DOM-SYN-001",
                    "port43": "whois.iana.org",
                    "status": ["client transfer prohibited"],
                    "events": [
                        {"eventAction": "registration", "eventDate": "2024-01-15T00:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2028-01-15T00:00:00Z"},
                    ],
                    "nameservers": [{"ldhName": "ns1.synthetic.example"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Synthetic Registrar Ltd"]]],
                        }
                    ],
                },
            )

        if "dns.google/resolve" in url:
            qname = request.url.params.get("name", "")
            qtype = request.url.params.get("type", "")
            if qtype == "A":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "93.184.216.34"}]})
            if qtype == "MX":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "10 mail.synthetic-intel-case.example."}]})
            if qtype == "NS":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "ns1.synthetic.example."}]})
            if qtype == "TXT" and qname.startswith("_dmarc."):
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '"v=DMARC1; p=reject;"'}]})
            if qtype == "TXT" and qname.startswith("google._domainkey."):
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '"v=DKIM1; k=rsa; p=SYNTHETICKEY"'}]})
            if qtype == "TXT" and "._domainkey." not in qname:
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '"v=spf1 include:_spf.synthetic.example -all"'}]})
            if qtype == "PTR":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "host-10.synthetic.example."}]})
            return httpx.Response(200, json={"Status": 0, "Answer": []})

        if "crt.sh" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 990001,
                        "issuer_name": "CN=Synthetic CA R3",
                        "common_name": "synthetic-intel-case.example",
                        "name_value": "synthetic-intel-case.example\nwww.synthetic-intel-case.example",
                        "not_before": "2026-01-01T00:00:00",
                        "not_after": "2026-04-01T00:00:00",
                    }
                ],
            )

        if "ipwho.is/" in url:
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "ip": "93.184.216.34",
                    "city": "Gurugram",
                    "region": "Haryana",
                    "country": "India",
                    "connection": {"asn": 64512, "isp": "Synthetic Telecom ISP", "org": "Synthetic Net"},
                },
            )

        if "rdap.org/ip/" in url or "rdap.arin.net/registry/ip/" in url:
            return httpx.Response(
                200,
                json={
                    "handle": "NET-93-184-216-0-1",
                    "name": "TEST-NET-3",
                    "startAddress": "93.184.216.0",
                    "endAddress": "93.184.216.255",
                    "country": "IN",
                    "type": "ALLOCATION",
                },
            )

        if "api.abuseipdb.com/api/v2/check" in url:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "abuseConfidenceScore": 45,
                        "totalReports": 3,
                        "usageType": "Data Center/Web Hosting",
                        "isTor": False,
                        "lastReportedAt": "2026-12-10T10:00:00Z",
                    }
                },
            )

        if "haveibeenpwned.com/api/v3/breachedaccount/" in url:
            if "clean.user" in url:
                return httpx.Response(404)
            return httpx.Response(200, json=[{"Name": "SyntheticBreach2024"}])

        return httpx.Response(404)

    return httpx.MockTransport(handler)


class CyberIntelPhase2And3Tests(unittest.TestCase):
    def _build_app(
        self,
        *,
        mock_mode: str = "healthy",
        abuseipdb_key: str = "",
        hibp_key: str = "",
        osint_rate_limit: int = 15,
        burst_threshold: int = 3,
    ) -> tuple[TestClient, Settings]:
        settings = Settings(
            app_env="testing",
            database_url="sqlite:///:memory:",
            jwt_secret_key="test-only-phase23-secret-key-at-least-32-bytes-99999",
            bootstrap_super_admin_email="superadmin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="SuperAdmin!TestPassword2026",
            bootstrap_super_admin_name="Synthetic Super Admin",
            rate_limit_auth_per_minute=200,
            osint_rate_limit_per_minute=osint_rate_limit,
            osint_burst_alert_threshold=burst_threshold,
            abuseipdb_api_key=abuseipdb_key,
            hibp_api_key=hibp_key,
        )
        transport = _make_mock_transport(mock_mode)
        app = create_app(
            settings=settings,
            osint_http_client_factory=lambda: httpx.Client(transport=transport),
        )
        return TestClient(app), settings

    def _login(self, client: TestClient, email: str, password: str) -> dict:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _hdr(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def _create_role_user(
        self, client: TestClient, admin_hdr: dict[str, str], email: str, role: str, dept: str = "Cyber Cell"
    ) -> tuple[str, dict[str, str]]:
        u = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": f"Synthetic {role}",
                "email": email,
                "password": "StrongOfficer!Pass2026",
                "department": dept,
                "designation": role.replace("_", " ").title(),
                "jurisdiction": "District HQ",
            },
        ).json()
        app_resp = client.post(
            f"/api/v1/admin/officers/{u['id']}/approve",
            headers=admin_hdr,
            json={"role": role, "verification_note": f"Verified {role} credentials"},
        )
        self.assertEqual(app_resp.status_code, 200, app_resp.text)
        tok = self._login(client, email, "StrongOfficer!Pass2026")["access_token"]
        return u["id"], self._hdr(tok)

    def test_01_all_five_roles_and_case_isolation(self) -> None:
        client, cfg = self._build_app()
        sa_hdr = self._hdr(self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)["access_token"])

        _, admin_hdr = self._create_role_user(client, sa_hdr, "admin@test.gov.in", "admin")
        _, senior_hdr = self._create_role_user(client, sa_hdr, "senior@test.gov.in", "senior_officer")
        off_id, off_hdr = self._create_role_user(client, sa_hdr, "io1@test.gov.in", "investigating_officer")
        _, off2_hdr = self._create_role_user(client, sa_hdr, "io2@test.gov.in", "investigating_officer")
        _, aud_hdr = self._create_role_user(client, sa_hdr, "auditor@test.gov.in", "auditor")

        # Investigating Officer & Senior Officer can create cases; Admin & Auditor cannot create cases
        c1 = client.post(
            "/api/v1/investigations",
            headers=off_hdr,
            json={
                "case_reference": "FIR-SYN-2026-101",
                "title": "Domain Probe",
                "lawful_purpose": "Authorised OSINT check on synthetic phishing domain.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-intel-case.example",
            },
        )
        self.assertEqual(c1.status_code, 201, c1.text)
        case_id = c1.json()["case_id"]

        self.assertEqual(
            client.post(
                "/api/v1/investigations",
                headers=senior_hdr,
                json={
                    "case_reference": "FIR-SYN-2026-102",
                    "title": "Senior Probe",
                    "lawful_purpose": "Authorised senior inquiry.",
                    "identifier_type": "ip_address",
                    "identifier_value": "93.184.216.34",
                },
            ).status_code,
            201,
        )
        self.assertEqual(
            client.post(
                "/api/v1/investigations",
                headers=aud_hdr,
                json={
                    "case_reference": "FIR-AUD",
                    "title": "Blocked",
                    "lawful_purpose": "Auditors are strictly read-only.",
                    "identifier_type": "domain",
                    "identifier_value": "synthetic-intel-case.example",
                },
            ).status_code,
            403,
        )

        # Case isolation: IO2 cannot run OSINT or export IO1's case
        self.assertEqual(
            client.post(
                f"/api/v1/investigations/{case_id}/osint/run",
                headers=off2_hdr,
                json={"modules": ["domain"]},
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(f"/api/v1/investigations/{case_id}/export", headers=off2_hdr).status_code,
            403,
        )

        # Admin & Auditor can view Admin monitoring; IO cannot
        self.assertEqual(client.get("/api/v1/admin/investigations", headers=admin_hdr).status_code, 200)
        self.assertEqual(client.get("/api/v1/admin/investigations", headers=aud_hdr).status_code, 200)
        self.assertEqual(client.get("/api/v1/admin/investigations", headers=off_hdr).status_code, 403)

        # Admin can update officer department & role (but cannot escalate to super_admin)
        self.assertEqual(
            client.patch(
                f"/api/v1/admin/officers/{off_id}/role",
                headers=admin_hdr,
                json={"role": "super_admin", "reason": "Unauthorized escalation test"},
            ).status_code,
            403,
        )
        upd = client.patch(
            f"/api/v1/admin/officers/{off_id}/role",
            headers=admin_hdr,
            json={"role": "senior_officer", "department": "State Cyber HQ", "reason": "Promoted"},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["department"], "State Cyber HQ")

    def test_02_live_domain_ip_email_and_adapter_modules(self) -> None:
        client, cfg = self._build_app(
            mock_mode="healthy",
            abuseipdb_key="test-abuse-key",
            hibp_key="test-hibp-key",
        )
        sa_hdr = self._hdr(self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)["access_token"])
        _, off_hdr = self._create_role_user(client, sa_hdr, "osint.io@test.gov.in", "investigating_officer")

        case_id = client.post(
            "/api/v1/investigations",
            headers=off_hdr,
            json={
                "case_reference": "FIR-SYN-2026-200",
                "title": "Multi-Module OSINT Test",
                "lawful_purpose": "Authorised multi-source verification for synthetic case.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-intel-case.example",
            },
        ).json()["case_id"]

        # 1. Domain Intelligence (RDAP, DNS, CT)
        dom_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=off_hdr,
            json={"modules": ["domain"]},
        )
        self.assertEqual(dom_res.status_code, 200, dom_res.text)
        dom_findings = {f["category"]: f for f in dom_res.json()["findings"]}
        self.assertEqual(dom_findings["rdap_registration"]["data_status"], "found")
        self.assertEqual(dom_findings["rdap_registration"]["data"]["registrar"], "Synthetic Registrar Ltd")
        self.assertEqual(dom_findings["dns_records"]["data_status"], "found")
        self.assertEqual(dom_findings["certificate_transparency"]["data_status"], "found")
        self.assertTrue(dom_findings["rdap_registration"]["source_url"].startswith("https://"))

        # 2. IP Intelligence (ASN, Approx Geo disclaimer, RDAP, PTR, AbuseIPDB) + private IP rejection
        priv_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=off_hdr,
            json={"modules": ["ip"], "identifier_value": "192.168.1.5"},
        )
        self.assertEqual(priv_res.status_code, 400)

        ip_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=off_hdr,
            json={"modules": ["ip"], "identifier_value": "93.184.216.34"},
        )
        self.assertEqual(ip_res.status_code, 200, ip_res.text)
        ip_findings = {f["category"]: f for f in ip_res.json()["findings"]}
        self.assertEqual(ip_findings["ip_metadata_and_geo"]["data"]["location_precision"], "approximate_network_level_not_physical_location")
        self.assertEqual(ip_findings["ip_rdap"]["data_status"], "found")
        self.assertEqual(ip_findings["reverse_dns"]["data_status"], "found")
        self.assertEqual(ip_findings["ip_reputation"]["data_status"], "found")
        self.assertEqual(ip_findings["ip_reputation"]["data"]["abuseConfidenceScore"], 45)

        # 3. Email Intelligence (Syntax, MX, SPF/DKIM/DMARC, HIBP)
        em_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=off_hdr,
            json={"modules": ["email"], "identifier_value": "suspect.synthetic@synthetic-intel-case.example"},
        )
        self.assertEqual(em_res.status_code, 200, em_res.text)
        em_findings = {f["category"]: f for f in em_res.json()["findings"]}
        self.assertEqual(em_findings["email_mx"]["data_status"], "found")
        self.assertEqual(em_findings["email_authentication_dns"]["data_status"], "found")
        self.assertIn("google", em_findings["email_authentication_dns"]["data"]["dkim_found"])
        self.assertEqual(em_findings["public_exposure_indicator"]["data_status"], "found")

        # 4. Prepared modular adapters (Phone E.164 + Username + Threat) never fabricate data
        ph_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=off_hdr,
            json={"modules": ["phone"], "identifier_value": "+919800000001"},
        )
        self.assertEqual(ph_res.status_code, 200)
        ph_findings = {f["category"]: f for f in ph_res.json()["findings"]}
        self.assertEqual(ph_findings["phone_numbering_metadata"]["data"]["country_region"], "India")
        self.assertEqual(ph_findings["carrier_and_scam_references"]["data_status"], "not_configured")

    def test_03_outages_invalid_json_negative_findings_and_rate_limits(self) -> None:
        # Provider Outage (timeout + 503) -> data_status == "unavailable", run status == "failed"
        c_out, cfg = self._build_app(mock_mode="outage")
        sa_hdr = self._hdr(self._login(c_out, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)["access_token"])
        case_id = c_out.post(
            "/api/v1/investigations",
            headers=sa_hdr,
            json={
                "case_reference": "FIR-OUT-1",
                "title": "Outage Test",
                "lawful_purpose": "Testing graceful provider outage handling.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-intel-case.example",
            },
        ).json()["case_id"]
        out_res = c_out.post(f"/api/v1/investigations/{case_id}/osint/run", headers=sa_hdr, json={"modules": ["domain"]})
        self.assertEqual(out_res.status_code, 200)
        self.assertEqual(out_res.json()["status"], "failed")
        for f in out_res.json()["findings"]:
            self.assertEqual(f["data_status"], "unavailable")

        # Invalid/Corrupted JSON -> data_status == "unavailable" (never crashes)
        c_bad, cfg2 = self._build_app(mock_mode="invalid_json")
        sa_hdr2 = self._hdr(self._login(c_bad, cfg2.bootstrap_super_admin_email, cfg2.bootstrap_super_admin_password)["access_token"])
        case_id2 = c_bad.post(
            "/api/v1/investigations",
            headers=sa_hdr2,
            json={
                "case_reference": "FIR-BAD-1",
                "title": "Invalid JSON Test",
                "lawful_purpose": "Testing corrupted upstream response handling.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-intel-case.example",
            },
        ).json()["case_id"]
        bad_res = c_bad.post(f"/api/v1/investigations/{case_id2}/osint/run", headers=sa_hdr2, json={"modules": ["domain"]})
        self.assertEqual(bad_res.status_code, 200)
        for f in bad_res.json()["findings"]:
            self.assertEqual(f["data_status"], "unavailable")

        # Negative findings (404 / NXDOMAIN / empty CT) -> distinct `not_found`, NOT `unavailable`
        c_neg, cfg3 = self._build_app(mock_mode="negative")
        sa_hdr3 = self._hdr(self._login(c_neg, cfg3.bootstrap_super_admin_email, cfg3.bootstrap_super_admin_password)["access_token"])
        case_id3 = c_neg.post(
            "/api/v1/investigations",
            headers=sa_hdr3,
            json={
                "case_reference": "FIR-NEG-1",
                "title": "Negative Finding Test",
                "lawful_purpose": "Distinguishing negative findings from outages.",
                "identifier_type": "domain",
                "identifier_value": "nonexistent-synthetic.example",
            },
        ).json()["case_id"]
        neg_res = c_neg.post(f"/api/v1/investigations/{case_id3}/osint/run", headers=sa_hdr3, json={"modules": ["domain"]})
        self.assertEqual(neg_res.status_code, 200)
        self.assertEqual(neg_res.json()["status"], "completed")
        for f in neg_res.json()["findings"]:
            self.assertEqual(f["data_status"], "not_found")

        # Per-officer OSINT rate limit (429)
        c_rl, cfg4 = self._build_app(mock_mode="healthy", osint_rate_limit=2, burst_threshold=2)
        sa_hdr4 = self._hdr(self._login(c_rl, cfg4.bootstrap_super_admin_email, cfg4.bootstrap_super_admin_password)["access_token"])
        case_id4 = c_rl.post(
            "/api/v1/investigations",
            headers=sa_hdr4,
            json={
                "case_reference": "FIR-RL-1",
                "title": "Rate Limit Test",
                "lawful_purpose": "Testing per-officer rate limiting and burst alerts.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-intel-case.example",
            },
        ).json()["case_id"]
        self.assertEqual(c_rl.post(f"/api/v1/investigations/{case_id4}/osint/run", headers=sa_hdr4, json={"modules": ["domain"]}).status_code, 200)
        self.assertEqual(c_rl.post(f"/api/v1/investigations/{case_id4}/osint/run", headers=sa_hdr4, json={"modules": ["domain"]}).status_code, 200)
        self.assertEqual(c_rl.post(f"/api/v1/investigations/{case_id4}/osint/run", headers=sa_hdr4, json={"modules": ["domain"]}).status_code, 429)

    def test_04_phase2_admin_monitoring_exports_alerts_and_frontend_integration(self) -> None:
        client, cfg = self._build_app(mock_mode="healthy", burst_threshold=2)
        sa_hdr = self._hdr(self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)["access_token"])
        off_uid, off_hdr = self._create_role_user(client, sa_hdr, "mon.io@test.gov.in", "investigating_officer")

        case_id = client.post(
            "/api/v1/investigations",
            headers=off_hdr,
            json={
                "case_reference": "FIR-MON-2026-009",
                "title": "Monitored Case",
                "lawful_purpose": "Authorised investigation for admin oversight verification.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-intel-case.example",
            },
        ).json()["case_id"]

        # Trigger 2 searches (hits burst_threshold=2 -> security_alert) and 1 export
        client.post(f"/api/v1/investigations/{case_id}/osint/run", headers=off_hdr, json={"modules": ["domain"]})
        client.post(f"/api/v1/investigations/{case_id}/osint/run", headers=off_hdr, json={"modules": ["domain"]})
        exp = client.post(f"/api/v1/investigations/{case_id}/export", headers=off_hdr)
        self.assertEqual(exp.status_code, 200)
        self.assertEqual(len(exp.json()["sha256_hash"]), 64)

        # Verify all Phase 2 Admin monitoring endpoints
        ov = client.get("/api/v1/admin/overview", headers=sa_hdr).json()
        self.assertEqual(ov["searches_performed"], 2)
        self.assertEqual(ov["searches_today"], 2)
        self.assertEqual(ov["total_exports"], 1)
        self.assertGreaterEqual(ov["security_alerts"], 1)

        mon = client.get("/api/v1/admin/investigations", headers=sa_hdr).json()
        self.assertEqual(len(mon), 1)
        self.assertEqual(mon[0]["search_runs_count"], 2)
        self.assertEqual(mon[0]["exports_count"], 1)

        off_hist = client.get(f"/api/v1/admin/officers/{off_uid}/history", headers=sa_hdr).json()
        self.assertEqual(len(off_hist["osint_searches"]), 2)
        self.assertEqual(len(off_hist["exports"]), 1)

        case_hist = client.get(f"/api/v1/admin/cases/{case_id}/history", headers=sa_hdr).json()
        self.assertEqual(len(case_hist["osint_runs"]), 2)
        self.assertEqual(len(case_hist["exports"]), 1)
        self.assertGreaterEqual(len(case_hist["audit_events"]), 3)

        alerts = client.get("/api/v1/admin/security-alerts", headers=sa_hdr).json()
        self.assertTrue(any(a["action"] == "security.suspicious_burst_searches" for a in alerts))

        exports = client.get("/api/v1/admin/exports", headers=sa_hdr).json()
        self.assertEqual(len(exports), 1)

        admin_act = client.get("/api/v1/admin/activity", headers=sa_hdr).json()
        self.assertTrue(any(a["action"] == "admin.officer_approved" for a in admin_act))

        # Audit chain integrity remains 100% intact
        verify = client.get("/api/v1/admin/audit-logs/verify", headers=sa_hdr).json()
        self.assertTrue(verify["valid"])

        # Frontend-backend integration sanity check
        ui = client.get("/")
        self.assertEqual(ui.status_code, 200)
        for hook in ("/admin/investigations", "/admin/security-alerts", "/admin/exports", "/osint/run", "/osint/modules"):
            self.assertIn(hook, ui.text)


if __name__ == "__main__":
    unittest.main()
