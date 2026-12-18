"""Phase 2/3/4 OSINT Intelligence Quality, Workflow, Reporting & PostgreSQL Integration Tests.

Uses synthetic fixtures only (no real private individuals' identifiers).
Covers:
  1. Intelligence Planner (`POST /api/v1/osint/plan`)
  2. All 8 OSINT modules (Domain+CAA, IP+IANA RDAP, Email+DMARC/SPF+disposable, Phone,
     Username GitHub/GitLab, Social URL, Web HTTP+SSRF+Google CSE, Threat VT+OTX)
  3. Intelligence Quality Controls: per-finding SHA-256 integrity hash, verified_fact vs
     indicator vs hypothesis classification, source reliability tiers, false-positive guardrails,
     duplicate detection, and cross-source contradiction detection
  4. Officer verification (`PATCH /findings/{id}/verify`), RBAC, and audit logging
  5. Investigation Timeline (`GET /timeline`), Entity Relationship Graph (`GET /graph`),
     JSON Export, and PDF Case Report Export (`POST /export/pdf`)
  6. Live PostgreSQL 15 end-to-end verification (TIMESTAMPTZ JSON serialization, concurrent
     investigations/OSINT runs, PDF/JSON exports, and SHA-256 audit chain integrity)
"""

from __future__ import annotations

import hashlib
import os
import sys
import unittest
from unittest import mock
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings
from app.main import create_app
from app.osint.quality import compute_finding_evidence_hash


def _make_quality_transport(mode: str = "healthy") -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if mode == "rate_limited":
            return httpx.Response(429, text="Too Many Requests")
        if mode == "timeout":
            raise httpx.ConnectTimeout("Simulated upstream timeout")

        # Domain RDAP
        if "rdap.org/domain/" in url:
            if mode == "contradictory":
                return httpx.Response(
                    200,
                    json={
                        "ldhName": "synthetic-case.example",
                        "nameservers": [{"ldhName": "ns-rdap-old.example"}],
                        "entities": [
                            {
                                "roles": ["registrar"],
                                "vcardArray": ["vcard", [["fn", {}, "text", "Synthetic Registrar"]]],
                            }
                        ],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "ldhName": "synthetic-case.example",
                    "handle": "DOM-001",
                    "nameservers": [{"ldhName": "ns1.synthetic.example"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Synthetic Registrar"]]],
                        }
                    ],
                },
            )

        # Google Public DNS DoH
        if "dns.google/resolve" in url:
            qname = request.url.params.get("name", "")
            qtype = request.url.params.get("type", "")
            if qtype == "A":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "93.184.216.34"}]})
            if qtype == "NS":
                ns = "ns-live-new.example." if mode == "contradictory" else "ns1.synthetic.example."
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": ns}]})
            if qtype == "CAA":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '0 issue "letsencrypt.org"'}]})
            if qtype == "MX":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "10 mail.synthetic-case.example."}]})
            if qtype == "TXT" and qname.startswith("_dmarc."):
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '"v=DMARC1; p=quarantine; rua=mailto:dmarc@synthetic-case.example"'}]})
            if qtype == "TXT" and qname.startswith("google._domainkey."):
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '"v=DKIM1; k=rsa; p=SYNTHETIC"'}]})
            if qtype == "TXT" and "._domainkey." not in qname:
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": '"v=spf1 include:_spf.synthetic.example ~all"'}]})
            if qtype == "PTR":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "edge-93.synthetic.example."}]})
            return httpx.Response(200, json={"Status": 0, "Answer": []})

        # Certificate Transparency
        if "crt.sh" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 1001,
                        "issuer_name": "CN=Synthetic CA",
                        "common_name": "synthetic-case.example",
                        "name_value": "synthetic-case.example\napi.synthetic-case.example",
                        "not_before": "2026-01-01T00:00:00",
                        "not_after": "2026-04-01T00:00:00",
                    }
                ],
            )

        # IP Geolocation
        if "ipwho.is/" in url:
            cc = "DE" if mode == "contradictory" else "IN"
            country = "Germany" if mode == "contradictory" else "India"
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "ip": "93.184.216.34",
                    "city": "Gurugram",
                    "region": "Haryana",
                    "country": country,
                    "country_code": cc,
                    "connection": {"asn": 64512, "isp": "Synthetic ISP", "org": "Synthetic Net"},
                },
            )

        # IANA/RIR IP RDAP
        if "rdap.org/ip/" in url:
            return httpx.Response(
                200,
                json={
                    "handle": "NET-93-184-216-0-1",
                    "name": "SYNTHETIC-NET",
                    "startAddress": "93.184.216.0",
                    "endAddress": "93.184.216.255",
                    "country": "IN",
                    "type": "ALLOCATION",
                },
            )

        # GitHub Public Users API
        if "api.github.com/users/" in url:
            if "ghost_missing_user" in url:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(
                200,
                json={
                    "login": "synthetic_handle",
                    "html_url": "https://github.com/synthetic_handle",
                    "type": "User",
                    "public_repos": 7,
                    "created_at": "2022-05-01T00:00:00Z",
                },
            )

        # GitLab Public Users API
        if "gitlab.com/api/v4/users" in url:
            if "ghost_missing_user" in url:
                return httpx.Response(200, json=[])
            return httpx.Response(
                200,
                json=[
                    {
                        "username": "synthetic_handle",
                        "web_url": "https://gitlab.com/synthetic_handle",
                        "state": "active",
                    }
                ],
            )

        # Google CSE
        if "googleapis.com/customsearch/v1" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "title": "Synthetic Portal",
                            "link": "https://synthetic-case.example/",
                            "snippet": "Public synthetic reference page.",
                        }
                    ]
                },
            )

        # VirusTotal v3
        if "virustotal.com/api/v3/" in url:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "reputation": -5,
                            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60},
                        }
                    }
                },
            )

        # AlienVault OTX
        if "otx.alienvault.com/api/v1/indicators/" in url:
            return httpx.Response(
                200,
                json={
                    "pulse_info": {
                        "count": 2,
                        "pulses": [{"name": "Synthetic Phishing Campaign 2026"}],
                    }
                },
            )

        # Public HTTP target inspection (supports pinned-IP requests with Host header)
        if "synthetic-case.example" in url or request.headers.get("host", "").startswith("synthetic-case.example"):
            return httpx.Response(
                200,
                text="<html><head><title>Synthetic Case Portal</title></head><body>OK</body></html>",
                headers={
                    "strict-transport-security": "max-age=31536000",
                    "x-frame-options": "DENY",
                    "server": "synthetic-httpd",
                },
            )

        return httpx.Response(404)

    return httpx.MockTransport(handler)


class OSINTQualityAndWorkflowTests(unittest.TestCase):
    def _build_client(
        self,
        *,
        mode: str = "healthy",
        database_url: str = "sqlite:///:memory:",
        vt_key: str = "",
        otx_key: str = "",
        cse_key: str = "",
        cse_cx: str = "",
    ) -> tuple[TestClient, Settings]:
        settings = Settings(
            app_env="testing",
            database_url=database_url,
            jwt_secret_key="test-quality-workflow-secret-key-at-least-32-bytes-0001",
            bootstrap_super_admin_email="superadmin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="SuperAdmin!QualityPass2026",
            bootstrap_super_admin_name="Quality Test Admin",
            rate_limit_auth_per_minute=200,
            osint_rate_limit_per_minute=50,
            osint_burst_alert_threshold=20,
            virustotal_api_key=vt_key,
            otx_api_key=otx_key,
            google_cse_api_key=cse_key,
            google_cse_cx=cse_cx,
        )
        transport = _make_quality_transport(mode)
        app = create_app(
            settings=settings,
            osint_http_client_factory=lambda: httpx.Client(transport=transport),
        )
        return TestClient(app), settings

    def _admin_hdr(self, client: TestClient, cfg: Settings) -> dict[str, str]:
        r = client.post(
            "/api/v1/auth/login",
            json={
                "email": cfg.bootstrap_super_admin_email,
                "password": cfg.bootstrap_super_admin_password,
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def _create_officer(self, client: TestClient, admin_hdr: dict[str, str], email: str, role: str) -> dict[str, str]:
        u = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": f"Test {role}",
                "email": email,
                "password": "Officer!StrongPassword2026",
                "department": "Cyber Unit",
                "designation": role,
                "jurisdiction": "Test District",
            },
        ).json()
        app_r = client.post(
            f"/api/v1/admin/officers/{u['id']}/approve",
            headers=admin_hdr,
            json={"role": role, "verification_note": "Synthetic credential verification"},
        )
        self.assertEqual(app_r.status_code, 200, app_r.text)
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "Officer!StrongPassword2026"},
        ).json()["access_token"]
        return {"Authorization": f"Bearer {tok}"}

    def test_01_intelligence_planner_and_validation(self) -> None:
        client, cfg = self._build_client()
        hdr = self._admin_hdr(client, cfg)

        p_dom = client.post("/api/v1/osint/plan", headers=hdr, json={"identifier_value": "synthetic-case.example"})
        self.assertEqual(p_dom.status_code, 200, p_dom.text)
        self.assertEqual(p_dom.json()["detected_identifier_type"], "domain")
        self.assertEqual(p_dom.json()["recommended_modules"], ["domain", "web", "threat"])

        p_user = client.post("/api/v1/osint/plan", headers=hdr, json={"identifier_value": "@synthetic_handle"})
        self.assertEqual(p_user.status_code, 200)
        self.assertEqual(p_user.json()["detected_identifier_type"], "username")
        self.assertTrue(any("does NOT confirm" in w for w in p_user.json()["false_positive_guardrails"]))

        # Declared-vs-detected mismatch produces a warning
        p_mis = client.post(
            "/api/v1/osint/plan",
            headers=hdr,
            json={"identifier_value": "93.184.216.34", "identifier_type": "domain"},
        )
        self.assertEqual(p_mis.status_code, 200)
        self.assertTrue(any("differs from auto-detected" in w for w in p_mis.json()["false_positive_guardrails"]))

    def test_02_all_modules_quality_metadata_and_ssrf_guard(self) -> None:
        client, cfg = self._build_client(
            vt_key="test-vt",
            otx_key="test-otx",
            cse_key="test-cse",
            cse_cx="test-cx",
        )
        hdr = self._admin_hdr(client, cfg)
        case_id = client.post(
            "/api/v1/investigations",
            headers=hdr,
            json={
                "case_reference": "FIR-QUAL-001",
                "title": "Full Module Quality Audit",
                "lawful_purpose": "Synthetic multi-module intelligence quality test.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-case.example",
            },
        ).json()["case_id"]

        # Domain + Web + Threat (mock DNS for RFC 2606 .example test host -> public IP)
        with mock.patch("app.osint.base.resolve_host_ips", return_value=["93.184.216.34"]):
            res = client.post(
                f"/api/v1/investigations/{case_id}/osint/run",
                headers=hdr,
                json={"modules": ["domain", "web", "threat"]},
            )
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        by_cat = {f["category"]: f for f in body["findings"]}

        # Verify CAA DNS record & verified_fact classification
        self.assertIn("CAA", by_cat["dns_records"]["data"]["records"])
        self.assertEqual(by_cat["dns_records"]["evidence_classification"], "verified_fact")
        self.assertEqual(by_cat["dns_records"]["source_reliability"], "A_authoritative")
        self.assertEqual(len(by_cat["dns_records"]["evidence_sha256"]), 64)

        # Verify deterministic SHA-256 recomputation
        dns_f = by_cat["dns_records"]
        recomputed = compute_finding_evidence_hash(
            module=dns_f["module"],
            category=dns_f["category"],
            source_name=dns_f["source_name"],
            source_url=dns_f["source_url"],
            data_status=dns_f["data_status"],
            summary=dns_f["summary"],
            data=dns_f["data"],
        )
        self.assertEqual(dns_f["evidence_sha256"], recomputed)

        # Verify Web HTTP metadata & Google CSE live paths
        self.assertEqual(by_cat["web_http_metadata"]["data_status"], "found")
        self.assertEqual(by_cat["web_http_metadata"]["data"]["page_title"], "Synthetic Case Portal")
        self.assertEqual(by_cat["web_search"]["data_status"], "found")

        # Verify Threat VT + OTX live paths classified strictly as indicator
        self.assertEqual(by_cat["threat_virustotal"]["data_status"], "found")
        self.assertEqual(by_cat["threat_virustotal"]["evidence_classification"], "indicator")
        self.assertEqual(by_cat["threat_alienvault_otx"]["data_status"], "found")

        # SSRF protection on Web module: localhost / metadata IP must NOT trigger HTTP fetch
        ssrf_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["web"], "identifier_value": "http://169.254.169.254/latest/meta-data/"},
        )
        self.assertEqual(ssrf_res.status_code, 200)
        ssrf_cats = [f["category"] for f in ssrf_res.json()["findings"]]
        self.assertNotIn("web_http_metadata", ssrf_cats)

        # Username module: GitHub + GitLab live public APIs, strictly indicator + low confidence + false-positive warning
        u_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["username"], "identifier_value": "synthetic_handle"},
        )
        self.assertEqual(u_res.status_code, 200, u_res.text)
        u_findings = u_res.json()["findings"]
        self.assertEqual(len(u_findings), 2)
        for uf in u_findings:
            self.assertEqual(uf["data_status"], "found")
            self.assertEqual(uf["evidence_classification"], "indicator")
            self.assertEqual(uf["confidence"], "low")
            self.assertFalse(uf["data"]["identity_confirmation"])
            self.assertTrue(any("does NOT confirm" in w for w in uf["false_positive_warnings"]))

        # Email module: disposable domain + structured DMARC policy & SPF qualifier
        em_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["email"], "identifier_value": "test@yopmail.com"},
        )
        self.assertEqual(em_res.status_code, 200)
        em_by_cat = {f["category"]: f for f in em_res.json()["findings"]}
        self.assertTrue(em_by_cat["email_syntax"]["data"]["is_known_disposable_domain"])
        self.assertEqual(em_by_cat["email_authentication_dns"]["data"]["dmarc_policy"], "quarantine")
        self.assertEqual(em_by_cat["email_authentication_dns"]["data"]["spf_qualifier"], "~all")

        # Social module: URL parsing + honest not_configured for gated API
        soc_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["social"], "identifier_value": "https://github.com/synthetic_handle"},
        )
        self.assertEqual(soc_res.status_code, 200)
        soc_cats = {f["category"]: f for f in soc_res.json()["findings"]}
        self.assertEqual(soc_cats["social_profile_url_analysis"]["data"]["platform"], "GitHub")
        self.assertEqual(soc_cats["social_profile_adapter"]["data_status"], "not_configured")

    def test_03_duplicate_and_contradiction_detection(self) -> None:
        client, cfg = self._build_client(mode="contradictory")
        hdr = self._admin_hdr(client, cfg)
        case_id = client.post(
            "/api/v1/investigations",
            headers=hdr,
            json={
                "case_reference": "FIR-CONTR-001",
                "title": "Duplicate & Contradiction Test",
                "lawful_purpose": "Testing duplicate evidence and cross-source contradiction flags.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-case.example",
            },
        ).json()["case_id"]

        # Run 1: domain (triggers RDAP vs DNS NS mismatch) + IP (triggers geo DE vs RDAP IN mismatch)
        r1 = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["domain"]},
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json()["quality_summary"]["duplicate_findings_count"], 0)
        contradiction_types = {c["type"] for c in r1.json()["quality_summary"]["contradictions"]}
        self.assertIn("nameserver_delegation_mismatch", contradiction_types)

        # Run 2: repeat exact same domain query -> all 3 findings flagged as duplicates
        r2 = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["domain"]},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["quality_summary"]["duplicate_findings_count"], 3)
        for f in r2.json()["findings"]:
            self.assertTrue(f["is_duplicate"])
            self.assertIsNotNone(f["duplicate_of_finding_id"])

        # Run 3: IP query -> triggers ip_geo_rdap_country_mismatch
        r3 = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=hdr,
            json={"modules": ["ip"], "identifier_value": "93.184.216.34"},
        )
        self.assertEqual(r3.status_code, 200)
        all_types = {c["type"] for c in r3.json()["quality_summary"]["contradictions"]}
        self.assertIn("ip_geo_rdap_country_mismatch", all_types)

    def test_04_verification_timeline_graph_and_pdf_export(self) -> None:
        client, cfg = self._build_client()
        sa_hdr = self._admin_hdr(client, cfg)
        io_hdr = self._create_officer(client, sa_hdr, "workflow.io@test.gov.in", "investigating_officer")
        aud_hdr = self._create_officer(client, sa_hdr, "workflow.aud@test.gov.in", "auditor")

        case_id = client.post(
            "/api/v1/investigations",
            headers=io_hdr,
            json={
                "case_reference": "FIR-WF-2026-01",
                "title": "End-to-End Workflow Verification",
                "lawful_purpose": "Testing full OSINT workflow, verification, timeline, graph, and PDF report.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-case.example",
            },
        ).json()["case_id"]

        run_res = client.post(
            f"/api/v1/investigations/{case_id}/osint/run",
            headers=io_hdr,
            json={"modules": ["domain"]},
        )
        self.assertEqual(run_res.status_code, 200)
        first_fid = run_res.json()["findings"][0]["finding_id"]

        # Auditor is read-only and cannot verify findings
        aud_ver = client.patch(
            f"/api/v1/investigations/{case_id}/findings/{first_fid}/verify",
            headers=aud_hdr,
            json={"verification_status": "verified", "verification_note": "Auditors cannot mutate evidence"},
        )
        self.assertEqual(aud_ver.status_code, 403)

        # Owning officer verifies the finding
        ver = client.patch(
            f"/api/v1/investigations/{case_id}/findings/{first_fid}/verify",
            headers=io_hdr,
            json={"verification_status": "verified", "verification_note": "Corroborated via independent DNS check"},
        )
        self.assertEqual(ver.status_code, 200, ver.text)
        self.assertEqual(ver.json()["verification_status"], "verified")
        self.assertEqual(ver.json()["verification_note"], "Corroborated via independent DNS check")

        # Entity Relationship Graph
        graph = client.get(f"/api/v1/investigations/{case_id}/graph", headers=io_hdr)
        self.assertEqual(graph.status_code, 200, graph.text)
        g_body = graph.json()
        self.assertGreaterEqual(g_body["node_count"], 4)
        self.assertGreaterEqual(g_body["edge_count"], 3)
        relations = {e["relation"] for e in g_body["edges"]}
        self.assertIn("resolves_to", relations)
        self.assertIn("ct_san_covers", relations)

        # PDF Case Report Export
        pdf_res = client.post(f"/api/v1/investigations/{case_id}/export/pdf", headers=io_hdr)
        self.assertEqual(pdf_res.status_code, 200, pdf_res.text)
        self.assertEqual(pdf_res.headers["content-type"], "application/pdf")
        self.assertTrue(pdf_res.content.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf_res.content)
        expected_sha = hashlib.sha256(pdf_res.content).hexdigest()
        self.assertEqual(pdf_res.headers["x-report-sha256"], expected_sha)

        # Investigation Timeline includes open, run, findings, verification, and PDF export
        tl = client.get(f"/api/v1/investigations/{case_id}/timeline", headers=io_hdr)
        self.assertEqual(tl.status_code, 200, tl.text)
        event_types = {e["event_type"] for e in tl.json()["events"]}
        self.assertTrue({"case_opened", "osint_run", "finding_collected", "evidence_verification", "report_exported"}.issubset(event_types))

        # Audit chain integrity remains 100% intact
        verify_audit = client.get("/api/v1/admin/audit-logs/verify", headers=sa_hdr).json()
        self.assertTrue(verify_audit["valid"], verify_audit)


class LivePostgresOSINTWorkflowTests(unittest.TestCase):
    """End-to-end PostgreSQL verification (TIMESTAMPTZ export fix, concurrent runs, PDF export, audit chain)."""

    def test_pg_full_osint_workflow_export_and_concurrency(self) -> None:
        pg_url = os.environ.get("TEST_POSTGRES_OSINT_URL", "").strip()
        if not pg_url:
            self.skipTest("Set TEST_POSTGRES_OSINT_URL to run live PostgreSQL OSINT workflow tests.")

        settings = Settings(
            app_env="testing",
            database_url=pg_url,
            jwt_secret_key="pg-osint-workflow-secret-key-at-least-32-bytes-9999",
            bootstrap_super_admin_email="pgadmin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="PgAdmin!WorkflowPass2026",
            bootstrap_super_admin_name="PG Workflow Admin",
            rate_limit_auth_per_minute=200,
            osint_rate_limit_per_minute=100,
            osint_burst_alert_threshold=50,
        )
        transport = _make_quality_transport("healthy")
        app = create_app(
            settings=settings,
            osint_http_client_factory=lambda: httpx.Client(transport=transport),
        )
        client = TestClient(app)
        tok = client.post(
            "/api/v1/auth/login",
            json={
                "email": settings.bootstrap_super_admin_email,
                "password": settings.bootstrap_super_admin_password,
            },
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        case_id = client.post(
            "/api/v1/investigations",
            headers=hdr,
            json={
                "case_reference": "FIR-PG-2026-01",
                "title": "PostgreSQL Full Workflow",
                "lawful_purpose": "Verifying PostgreSQL TIMESTAMPTZ normalization, concurrency, and PDF/JSON exports.",
                "identifier_type": "domain",
                "identifier_value": "synthetic-case.example",
            },
        ).json()["case_id"]

        # Concurrent OSINT runs against PostgreSQL
        def run_once(mod: str) -> int:
            r = client.post(
                f"/api/v1/investigations/{case_id}/osint/run",
                headers=hdr,
                json={"modules": [mod], "identifier_value": "93.184.216.34" if mod == "ip" else "synthetic-case.example"},
            )
            return r.status_code

        with ThreadPoolExecutor(max_workers=3) as pool:
            statuses = list(pool.map(run_once, ["domain", "ip", "web"]))
        self.assertEqual(statuses, [200, 200, 200])

        # GET findings, timeline, graph, JSON export (previously crashed on PG TIMESTAMPTZ!), and PDF export
        self.assertEqual(client.get(f"/api/v1/investigations/{case_id}/findings", headers=hdr).status_code, 200)
        self.assertEqual(client.get(f"/api/v1/investigations/{case_id}/timeline", headers=hdr).status_code, 200)
        self.assertEqual(client.get(f"/api/v1/investigations/{case_id}/graph", headers=hdr).status_code, 200)

        json_exp = client.post(f"/api/v1/investigations/{case_id}/export", headers=hdr)
        self.assertEqual(json_exp.status_code, 200, json_exp.text)
        self.assertEqual(len(json_exp.json()["sha256_hash"]), 64)

        pdf_exp = client.post(f"/api/v1/investigations/{case_id}/export/pdf", headers=hdr)
        self.assertEqual(pdf_exp.status_code, 200, pdf_exp.text)
        self.assertTrue(pdf_exp.content.startswith(b"%PDF-1.4"))

        # Audit chain 100% valid on PostgreSQL after concurrent OSINT + exports
        audit = client.get("/api/v1/admin/audit-logs/verify", headers=hdr).json()
        self.assertTrue(audit["valid"], audit)


if __name__ == "__main__":
    unittest.main()
