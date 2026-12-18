"""Comprehensive Automated Test Suite for the CYBER INTEL AI Advanced Intelligence Engine.

Covers:
  - All 8 identifier types (phone, email, username, profile_url, domain, ip, url, file_hash)
  - Priority 0 adapters (IntelOwl REST, OpenCTI STIX 2.1 GraphQL, MISP REST)
  - Priority 1 isolated worker adapters (Subfinder passive, BBOT passive, Nuclei strictly authorised active)
  - Worker HMAC-SHA256 service-to-service signing & replay verification
  - Failure isolation (timeouts, HTTP 500, HTTP 429 rate limits, invalid JSON, adapter crashes)
  - Common Evidence Schema (all 21 required fields)
  - Cross-source correlation (deduplication, corroboration, contradictions, human-identity guardrail)
  - Persistent Cyber Cell-isolated Knowledge Graph & STIX 2.1 bundle export
  - Multi-Cell RBAC & HQ Inspection isolation on Intelligence Jobs & Knowledge Graph
  - SSRF & DNS rebinding blocking on recon and active assessment targets
  - Unauthorised active scan blocking (disabled by default, missing authorisation, bad templates)
  - Evidence-backed investigative report generation (zero paid AI dependencies)
  - Live PostgreSQL 15 migration 006 integration test
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings
from app.intel.correlation import correlate_evidence
from app.intel.schema import NormalizedEvidenceRecord, compute_raw_reference_hash, detect_identifier_type
from app.intel.workers import verify_worker_signature, compute_worker_signature
from app.main import create_app

REQUIRED_21_EVIDENCE_FIELDS = {
    "evidence_id",
    "search_id",
    "case_id",
    "cyber_cell_id",
    "officer_id",
    "source_tool",
    "source_type",
    "source_url",
    "target_identifier",
    "target_type",
    "observed_entity_type",
    "observed_entity_value",
    "finding_summary",
    "raw_reference_hash",
    "collected_at",
    "event_timestamp",
    "confidence_score",
    "verification_status",
    "classification",
    "false_positive_risk",
    "contradiction_flags",
}


def _mock_osint_transport(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if "rdap" in url:
        return httpx.Response(
            200,
            json={
                "ldhName": "example.com",
                "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}],
                "nameservers": [{"ldhName": "a.iana-servers.net"}],
            },
        )
    if "dns.google" in url:
        return httpx.Response(
            200,
            json={"Status": 0, "Answer": [{"name": "example.com.", "type": 1, "data": "93.184.216.34"}]},
        )
    if "crt.sh" in url:
        return httpx.Response(200, json=[{"name_value": "www.example.com", "not_before": "2026-01-01T00:00:00Z"}])
    if "ipwho.is" in url:
        return httpx.Response(
            200,
            json={"success": True, "ip": "93.184.216.34", "country": "United States", "connection": {"asn": 15133}},
        )
    return httpx.Response(404, json={"detail": "not found"})


def _make_full_mock_worker_transport(
    *,
    intelowl_malicious: bool = True,
    misp_to_ids: bool = True,
    fail_bbot_status: int | None = None,
    timeout_subfinder: bool = False,
    invalid_json_misp: bool = False,
):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        if url.endswith("/api/healthcheck") or url.endswith("/servers/getVersion") or url.endswith("/health"):
            return httpx.Response(200, json={"status": "ok"})

        if "/api/analyze_observable" in url:
            assert request.headers.get("authorization") == "Token intelowl-test-key"
            return httpx.Response(200, json={"job_id": 42})
        if "/api/jobs/42" in url:
            return httpx.Response(
                200,
                json={
                    "job_id": 42,
                    "status": "reported_without_fails",
                    "analyzer_reports": [
                        {
                            "name": "VirusTotal_v3_Get_Observable",
                            "status": "SUCCESS",
                            "end_time": "2026-12-18T10:00:00Z",
                            "report": {
                                "malicious": intelowl_malicious,
                                "verdict": "malicious" if intelowl_malicious else "clean",
                                "confidence": 0.88 if intelowl_malicious else 0.80,
                                "summary": "Flagged by threat engine" if intelowl_malicious else "Clean verdict",
                            },
                        }
                    ],
                },
            )

        if url.endswith("/graphql"):
            body = json.loads(request.content.decode("utf-8"))
            if "about" in body.get("query", ""):
                return httpx.Response(200, json={"data": {"about": {"version": "7.261215.0"}}})
            target = body.get("variables", {}).get("search", "example.com")
            return httpx.Response(
                200,
                json={
                    "data": {
                        "stixCyberObservables": {
                            "edges": [
                                {
                                    "node": {
                                        "id": "obs-101",
                                        "standard_id": "domain-name--11111111-1111-1111-1111-111111111111",
                                        "entity_type": "Domain-Name",
                                        "observable_value": target,
                                        "x_opencti_score": 85,
                                        "created_at": "2026-12-17T08:00:00Z",
                                        "updated_at": "2026-12-18T09:00:00Z",
                                        "objectLabel": [{"value": "phishing"}],
                                        "indicators": {
                                            "edges": [
                                                {
                                                    "node": {
                                                        "id": "ind-1",
                                                        "name": "Suspected Phishing Infrastructure",
                                                        "pattern": f"[domain-name:value = '{target}']",
                                                        "confidence": 85,
                                                        "valid_from": "2026-12-17T08:00:00Z",
                                                    }
                                                }
                                            ]
                                        },
                                    }
                                }
                            ]
                        }
                    }
                },
            )

        if "/attributes/restSearch" in url:
            if invalid_json_misp:
                return httpx.Response(200, content=b"<html>not json</html>")
            body = json.loads(request.content.decode("utf-8"))
            val = body.get("value", "example.com")
            return httpx.Response(
                200,
                json={
                    "response": {
                        "Attribute": [
                            {
                                "event_id": "9001",
                                "type": "domain",
                                "category": "Network activity",
                                "value": val,
                                "to_ids": misp_to_ids,
                                "timestamp": "1766000000",
                                "Event": {"info": "Phishing campaign IOC"},
                                "Tag": [{"name": "tlp:amber"}],
                            }
                        ]
                    }
                },
            )

        if "/v1/subfinder/enumerate" in url:
            if timeout_subfinder:
                raise httpx.ReadTimeout("Subfinder worker timed out")
            assert "authorization" not in request.headers
            assert verify_worker_signature(
                "worker-super-secret",
                request.headers.get("x-cia-timestamp", ""),
                request.headers.get("x-cia-signature", ""),
                request.content,
                nonce=request.headers.get("x-cia-nonce", ""),
            )
            return httpx.Response(
                200,
                json={
                    "domain": "example.com",
                    "subdomains": [
                        {"host": "api.example.com", "sources": ["crtsh", "virustotal"]},
                        {"host": "mail.example.com", "sources": ["crtsh"]},
                    ],
                },
            )

        if "/v1/bbot/scan" in url:
            if fail_bbot_status is not None:
                return httpx.Response(fail_bbot_status, json={"detail": "upstream error"})
            assert "authorization" not in request.headers
            assert verify_worker_signature(
                "worker-super-secret",
                request.headers.get("x-cia-timestamp", ""),
                request.headers.get("x-cia-signature", ""),
                request.content,
                nonce=request.headers.get("x-cia-nonce", ""),
            )
            return httpx.Response(
                200,
                json={
                    "target": "example.com",
                    "events": [
                        {"type": "DNS_NAME", "data": "api.example.com", "module": "certspotter"},
                        {"type": "IP_ADDRESS", "data": "93.184.216.34", "module": "dnsresolve"},
                    ],
                },
            )

        if "/v1/nuclei/assess" in url:
            assert "authorization" not in request.headers
            assert verify_worker_signature(
                "worker-super-secret",
                request.headers.get("x-cia-timestamp", ""),
                request.headers.get("x-cia-signature", ""),
                request.content,
                nonce=request.headers.get("x-cia-nonce", ""),
            )
            body = json.loads(request.content.decode("utf-8"))
            assert body["restrict_local_network_access"] is True
            assert body["authorisation_id"]
            return httpx.Response(
                200,
                json={
                    "findings": [
                        {
                            "template-id": "http-missing-security-headers",
                            "info": {"name": "Missing Security Headers", "severity": "medium"},
                            "matched-at": "https://example.com",
                            "timestamp": "2026-12-18T10:05:00Z",
                        }
                    ]
                },
            )

        return httpx.Response(404, json={"detail": "unmocked endpoint"})

    return handler


class AdvancedIntelligenceEngineTests(unittest.TestCase):
    def _build_client(
        self,
        tmp_dir: str,
        *,
        db_url: str | None = None,
        configure_engines: bool = True,
        active_enabled: bool = False,
        worker_handler=None,
    ) -> TestClient:
        effective_db = db_url or f"sqlite:///{Path(tmp_dir) / 'intel_test.db'}"
        cfg = Settings(
            app_env="test",
            database_url=effective_db,
            jwt_secret_key="test-jwt-secret-key-for-intel-suite",
            bootstrap_super_admin_email="superadmin@cyberintel.gov.in",
            bootstrap_super_admin_password="SuperStrongTestPassword!2026",
            osint_rate_limit_per_minute=200,
            intelowl_url="https://intelowl.internal" if configure_engines else "",
            intelowl_api_key="intelowl-test-key" if configure_engines else "",
            opencti_url="https://opencti.internal" if configure_engines else "",
            opencti_api_key="opencti-test-key" if configure_engines else "",
            misp_url="https://misp.internal" if configure_engines else "",
            misp_api_key="misp-test-key" if configure_engines else "",
            worker_shared_secret="worker-super-secret" if configure_engines else "",
            subfinder_worker_url="http://subfinder.internal:8080" if configure_engines else "",
            bbot_worker_url="http://bbot.internal:8080" if configure_engines else "",
            nuclei_worker_url="http://nuclei.internal:8080" if configure_engines else "",
            worker_max_retries=0,
            active_assessment_enabled=active_enabled,
        )
        osint_transport = httpx.MockTransport(_mock_osint_transport)
        w_transport = httpx.MockTransport(worker_handler or _make_full_mock_worker_transport())

        def default_dns(host: str, port: int) -> list[str]:
            if host == "rebind.evil.test":
                return ["169.254.169.254"]
            return ["93.184.216.34"]

        app = create_app(
            settings=cfg,
            osint_http_client_factory=lambda: httpx.Client(transport=osint_transport),
            worker_http_client_factory=lambda: httpx.Client(transport=w_transport),
            intel_dns_resolver=default_dns,
        )
        return TestClient(app)

    def _login(self, client: TestClient, email: str, password: str) -> dict[str, str]:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def _register_and_approve(
        self,
        client: TestClient,
        admin_headers: dict[str, str],
        *,
        full_name: str,
        email: str,
        password: str,
        role: str,
        cyber_cell_id: str | None = None,
    ) -> tuple[dict[str, str], str]:
        r = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": full_name,
                "email": email,
                "password": password,
                "department": "Cyber Crime",
                "designation": role,
                "jurisdiction": "District",
            },
        )
        self.assertEqual(r.status_code, 201, r.text)
        uid = r.json()["id"]
        ap = client.post(
            f"/api/v1/admin/officers/{uid}/approve",
            headers=admin_headers,
            json={"role": role, "cyber_cell_id": cyber_cell_id, "verification_note": "Verified credentials"},
        )
        self.assertEqual(ap.status_code, 200, ap.text)
        return self._login(client, email, password), uid

    def test_all_eight_identifier_types_detection(self):
        self.assertEqual(detect_identifier_type("+919876543210"), "phone")
        self.assertEqual(detect_identifier_type("investigator@example.com"), "email")
        self.assertEqual(detect_identifier_type("cyber_handle_01"), "username")
        self.assertEqual(detect_identifier_type("https://github.com/octocat"), "profile_url")
        self.assertEqual(detect_identifier_type("example.com"), "domain")
        self.assertEqual(detect_identifier_type("93.184.216.34"), "ip")
        self.assertEqual(detect_identifier_type("https://example.com/login?id=1"), "url")
        self.assertEqual(detect_identifier_type("44d88612fea8a8f36de82e1278abb02f"), "file_hash")
        self.assertEqual(detect_identifier_type("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"), "file_hash")
        self.assertEqual(
            detect_identifier_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            "file_hash",
        )

    def test_worker_hmac_signature_and_replay_protection(self):
        ts = str(int(time.time()))
        body = b'{"domain":"example.com"}'
        sig = compute_worker_signature("secret123", ts, body)
        self.assertTrue(verify_worker_signature("secret123", ts, sig, body))
        self.assertFalse(verify_worker_signature("wrong", ts, sig, body))
        self.assertFalse(verify_worker_signature("secret123", str(int(time.time()) - 999), sig, body))

    def test_human_identity_attribution_guardrail_on_username_overlap(self):
        ev1 = NormalizedEvidenceRecord(
            evidence_id="EVID-1",
            search_id="CIA-OSINT-2026-000001",
            case_id=None,
            cyber_cell_id=None,
            officer_id="CIA-OFF-2026-000001",
            source_tool="osint:username:github",
            source_type="internal_osint",
            source_url="https://github.com/suspect_x",
            target_identifier="sus***t_x",
            target_type="username",
            observed_entity_type="profile_url",
            observed_entity_value="https://github.com/suspect_x",
            finding_summary="Handle observed on GitHub",
            raw_reference_hash=compute_raw_reference_hash({"src": "github", "u": "suspect_x"}),
        )
        ev2 = NormalizedEvidenceRecord(
            evidence_id="EVID-2",
            search_id="CIA-OSINT-2026-000001",
            case_id=None,
            cyber_cell_id=None,
            officer_id="CIA-OFF-2026-000001",
            source_tool="opencti:stix2",
            source_type="threat_intel_platform",
            source_url="https://opencti.internal/obs/1",
            target_identifier="sus***t_x",
            target_type="username",
            observed_entity_type="profile_url",
            observed_entity_value="https://github.com/suspect_x",
            finding_summary="Handle reference in OpenCTI",
            raw_reference_hash=compute_raw_reference_hash({"src": "opencti", "u": "suspect_x"}),
        )
        corr = correlate_evidence(target_type="username", target_value="suspect_x", evidence_items=[ev1, ev2])
        for ev in corr.deduplicated_evidence:
            self.assertEqual(ev.classification, "analytical_hypothesis")
            self.assertEqual(ev.verification_status, "unverified")
        self.assertEqual(len(corr.relationships), 1)
        self.assertEqual(corr.relationships[0].relationship_type, "possible_alias_overlap")
        self.assertEqual(corr.relationships[0].verification_status, "unverified")
        self.assertIn("attribution_guardrail", corr.relationships[0].metadata)

    def test_end_to_end_orchestration_p0_p1_schema_correlation_kg_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(tmp, configure_engines=True, active_enabled=False)
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")

            h = client.get("/api/v1/intel/workers/health", headers=sa_headers)
            self.assertEqual(h.status_code, 200)
            health_map = {w["service"]: w["status"] for w in h.json()["workers"]}
            for svc in ("intelowl", "opencti", "misp", "subfinder", "bbot"):
                self.assertEqual(health_map[svc], "healthy")

            res = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "example.com"},
            )
            self.assertEqual(res.status_code, 200, res.text)
            data = res.json()
            self.assertTrue(data["search_id"].startswith("CIA-OSINT-"))
            self.assertIsNone(data["case_id"])
            self.assertEqual(data["status"], "completed")
            self.assertGreaterEqual(data["evidence_count"], 5)

            for ev in data["evidence"]:
                missing = REQUIRED_21_EVIDENCE_FIELDS - set(ev.keys())
                self.assertFalse(missing, f"Missing Common Evidence Schema fields: {missing}")
                self.assertEqual(len(ev["raw_reference_hash"]), 64)

            corroborated_vals = {c["entity_value"] for c in data["corroborated_entities"]}
            self.assertIn("api.example.com", corroborated_vals)

            report = data["report"]
            self.assertEqual(len(report["integrity_sha256"]), 64)
            self.assertEqual(len(report["timeline"]), data["evidence_count"])

            hash_res = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "44d88612fea8a8f36de82e1278abb02f"},
            )
            self.assertEqual(hash_res.status_code, 200, hash_res.text)
            self.assertEqual(hash_res.json()["target_type"], "file_hash")
            self.assertGreaterEqual(hash_res.json()["evidence_count"], 3)

            kg = client.get("/api/v1/intel/graph?entity_value=example.com", headers=sa_headers)
            self.assertEqual(kg.status_code, 200)
            self.assertGreaterEqual(kg.json()["entities_count"], 2)
            self.assertGreaterEqual(kg.json()["relationships_count"], 1)

            stix = client.get("/api/v1/intel/graph/stix?entity_value=example.com", headers=sa_headers)
            self.assertEqual(stix.status_code, 200)
            self.assertEqual(stix.json()["type"], "bundle")
            self.assertNotIn("spec_version", stix.json())
            self.assertNotIn("created", stix.json())
            self.assertTrue(all(o.get("spec_version") == "2.1" for o in stix.json()["objects"]))

    def test_honest_not_configured_when_external_engines_unset(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(tmp, configure_engines=False)
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            h = client.get("/api/v1/intel/workers/health", headers=sa_headers)
            self.assertEqual(h.status_code, 200)
            for w in h.json()["workers"]:
                self.assertEqual(w["status"], "not_configured")

            res = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "44d88612fea8a8f36de82e1278abb02f"},
            )
            self.assertEqual(res.status_code, 200)
            tasks = {t["tool_name"]: t["status"] for t in res.json()["tasks"]}
            self.assertEqual(tasks["intelowl"], "not_configured")
            self.assertEqual(tasks["opencti"], "not_configured")
            self.assertEqual(tasks["misp"], "not_configured")

    def test_failure_isolation_rate_limit_timeout_invalid_json_and_partial_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(
                tmp,
                configure_engines=True,
                worker_handler=_make_full_mock_worker_transport(
                    fail_bbot_status=429,
                    timeout_subfinder=True,
                    invalid_json_misp=True,
                ),
            )
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            res = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "example.com"},
            )
            self.assertEqual(res.status_code, 200, res.text)
            body = res.json()
            self.assertEqual(body["status"], "partial")
            task_map = {t["tool_name"]: t["status"] for t in body["tasks"]}
            self.assertEqual(task_map["subfinder"], "failed")
            self.assertEqual(task_map["bbot"], "rate_limited")
            self.assertEqual(task_map["misp"], "failed")
            self.assertEqual(task_map["intelowl"], "completed")
            self.assertEqual(task_map["opencti"], "completed")
            self.assertGreaterEqual(body["evidence_count"], 2)

    def test_contradiction_detection_between_independent_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(
                tmp,
                configure_engines=True,
                worker_handler=_make_full_mock_worker_transport(intelowl_malicious=False, misp_to_ids=True),
            )
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            res = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "example.com", "modules": ["intelowl", "opencti", "misp"]},
            )
            self.assertEqual(res.status_code, 200, res.text)
            body = res.json()
            self.assertGreaterEqual(len(body["contradictions"]), 1)
            self.assertEqual(body["contradictions"][0]["contradiction_type"], "verdict_conflict")
            self.assertGreaterEqual(body["report"]["counts"]["contradictory_evidence"], 1)

    def test_nuclei_active_assessment_strict_policy_and_ssrf_blocking(self):
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            client_disabled = self._build_client(tmp1, configure_engines=True, active_enabled=False)
            sa_d = self._login(client_disabled, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            r1 = client_disabled.post(
                "/api/v1/intel/investigate",
                headers=sa_d,
                json={"target_value": "example.com", "modules": ["nuclei"], "execution_mode": "authorised_active"},
            )
            self.assertEqual(r1.json()["tasks"][0]["status"], "blocked_policy")

            client_en = self._build_client(tmp2, configure_engines=True, active_enabled=True)
            sa_e = self._login(client_en, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            r2 = client_en.post(
                "/api/v1/intel/investigate",
                headers=sa_e,
                json={"target_value": "example.com", "modules": ["nuclei"], "execution_mode": "authorised_active"},
            )
            self.assertEqual(r2.json()["tasks"][0]["status"], "blocked_policy")

            bad_auth = client_en.post(
                "/api/v1/intel/active-authorisations",
                headers=sa_e,
                json={"target_host": "127.0.0.1", "target_type": "ip", "lawful_authority_ref": "WARRANT-01"},
            )
            self.assertEqual(bad_auth.status_code, 400)

            rebind_res = client_en.post(
                "/api/v1/intel/investigate",
                headers=sa_e,
                json={"target_value": "rebind.evil.test", "modules": ["subfinder", "nuclei"], "execution_mode": "authorised_active"},
            )
            self.assertTrue(all(t["status"] == "blocked_policy" for t in rebind_res.json()["tasks"]))

            auth_resp = client_en.post(
                "/api/v1/intel/active-authorisations",
                headers=sa_e,
                json={
                    "target_host": "example.com",
                    "target_type": "domain",
                    "lawful_authority_ref": "COURT-ORDER-2026-99",
                    "approved_templates": ["http/technologies", "http/misconfiguration"],
                    "expires_in_hours": 12,
                },
            )
            self.assertEqual(auth_resp.status_code, 201, auth_resp.text)

            bad_tmpl = client_en.post(
                "/api/v1/intel/investigate",
                headers=sa_e,
                json={
                    "target_value": "example.com",
                    "modules": ["nuclei"],
                    "execution_mode": "authorised_active",
                    "approved_templates": ["rce-exploit"],
                },
            )
            self.assertEqual(bad_tmpl.json()["tasks"][0]["status"], "blocked_policy")

            ok_active = client_en.post(
                "/api/v1/intel/investigate",
                headers=sa_e,
                json={
                    "target_value": "example.com",
                    "modules": ["nuclei"],
                    "execution_mode": "authorised_active",
                    "approved_templates": ["http/misconfiguration"],
                },
            )
            self.assertEqual(ok_active.status_code, 200)
            self.assertEqual(ok_active.json()["tasks"][0]["status"], "completed")
            self.assertEqual(ok_active.json()["evidence_count"], 1)

    def test_multi_cell_isolation_and_hq_inspection_gate_on_intel_jobs_and_kg(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(tmp, configure_engines=True)
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")

            c1 = client.post(
                "/api/v1/hq/cells",
                headers=sa_headers,
                json={"cell_id": "CELL-NORTH-01", "cell_name": "North Cyber Cell", "jurisdiction": "North District"},
            )
            c2 = client.post(
                "/api/v1/hq/cells",
                headers=sa_headers,
                json={"cell_id": "CELL-SOUTH-02", "cell_name": "South Cyber Cell", "jurisdiction": "South District"},
            )
            cell_a = c1.json()["cell_id"]
            cell_b = c2.json()["cell_id"]

            hq_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="HQ Inspector", email="hq@cyber.gov.in",
                password="HqPassword!2026", role="hq_admin", cyber_cell_id=None,
            )
            ca_admin_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="Cell A Incharge", email="ca_admin@cyber.gov.in",
                password="CellAPassword!2026", role="cell_admin", cyber_cell_id=cell_a,
            )
            off_a_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="Officer A", email="off_a@cyber.gov.in",
                password="OffAPassword!2026", role="investigating_officer", cyber_cell_id=cell_a,
            )
            off_b_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="Officer B", email="off_b@cyber.gov.in",
                password="OffBPassword!2026", role="investigating_officer", cyber_cell_id=cell_b,
            )

            job_resp = client.post(
                "/api/v1/intel/investigate",
                headers=off_a_headers,
                json={"target_value": "example.com", "modules": ["intelowl", "subfinder"]},
            )
            self.assertEqual(job_resp.status_code, 200, job_resp.text)
            job_id = job_resp.json()["job_id"]
            self.assertEqual(job_resp.json()["cyber_cell_id"], cell_a)

            self.assertEqual(client.get(f"/api/v1/intel/jobs/{job_id}", headers=ca_admin_headers).status_code, 200)
            self.assertEqual(client.get(f"/api/v1/intel/jobs/{job_id}", headers=off_b_headers).status_code, 403)
            kg_b = client.get("/api/v1/intel/graph", headers=off_b_headers)
            self.assertEqual(kg_b.status_code, 200)
            self.assertEqual(kg_b.json()["entities_count"], 0)

            self.assertEqual(client.get(f"/api/v1/intel/jobs/{job_id}", headers=hq_headers).status_code, 403)

            req_r = client.post(
                "/api/v1/hq/inspection-requests",
                headers=hq_headers,
                json={
                    "target_cell_id": cell_a,
                    "purpose_category": "compliance_review",
                    "reason": "Scheduled intelligence audit of Cell A",
                    "scope_type": "findings",
                    "search_ids": [job_resp.json()["search_id"]],
                    "requested_duration_hours": 12,
                },
            )
            self.assertEqual(req_r.status_code, 201, req_r.text)
            req_id = req_r.json()["request_id"]
            app_r = client.post(
                f"/api/v1/cell/inspection-requests/{req_id}/approve",
                headers=ca_admin_headers,
                json={"decision_note": "Approved for compliance audit"},
            )
            self.assertEqual(app_r.status_code, 200, app_r.text)
            self.assertEqual(client.get(f"/api/v1/intel/jobs/{job_id}", headers=hq_headers).status_code, 200)

    @unittest.skipUnless(
        os.getenv("TEST_POSTGRES_INTEL_URL"),
        "Set TEST_POSTGRES_INTEL_URL to run live PostgreSQL 15 migration 006 integration test",
    )
    def test_postgres_migration_006_and_live_intel_orchestration(self):
        pg_url = os.environ["TEST_POSTGRES_INTEL_URL"]
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(tmp, db_url=pg_url, configure_engines=True)
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            res = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "example.com", "modules": ["intelowl", "opencti", "misp", "subfinder", "bbot"]},
            )
            self.assertEqual(res.status_code, 200, res.text)
            self.assertEqual(res.json()["status"], "completed")
            self.assertGreaterEqual(res.json()["evidence_count"], 5)
            kg = client.get("/api/v1/intel/graph?entity_value=example.com", headers=sa_headers)
            self.assertEqual(kg.status_code, 200)
            self.assertGreaterEqual(kg.json()["entities_count"], 2)



    def test_audit_fix_01_hq_inspection_scope_audit_log_and_cancel_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(tmp, configure_engines=True)
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")

            c1 = client.post(
                "/api/v1/hq/cells",
                headers=sa_headers,
                json={"cell_id": "CELL-AUDIT-01", "cell_name": "Audit Cyber Cell", "jurisdiction": "Audit District"},
            )
            cell_id = c1.json()["cell_id"]
            hq_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="HQ Auditor", email="hq_audit@cyber.gov.in",
                password="HqPassword!2026", role="hq_admin", cyber_cell_id=None,
            )
            ca_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="Cell Admin", email="ca_audit@cyber.gov.in",
                password="CellAPassword!2026", role="cell_admin", cyber_cell_id=cell_id,
            )
            off_headers, _ = self._register_and_approve(
                client, sa_headers, full_name="Cell Officer", email="off_audit@cyber.gov.in",
                password="OffAPassword!2026", role="investigating_officer", cyber_cell_id=cell_id,
            )

            j1 = client.post(
                "/api/v1/intel/investigate",
                headers=off_headers,
                json={"target_value": "example.com", "modules": ["intelowl"]},
            ).json()
            j2 = client.post(
                "/api/v1/intel/investigate",
                headers=off_headers,
                json={"target_value": "example.com", "modules": ["misp"]},
            ).json()

            # HQ requests inspection scoped ONLY to j1's search_id
            req = client.post(
                "/api/v1/hq/inspection-requests",
                headers=hq_headers,
                json={
                    "target_cell_id": cell_id,
                    "purpose_category": "compliance_review",
                    "reason": "Scoped audit of single Search ID",
                    "scope_type": "search_ids",
                    "search_ids": [j1["search_id"]],
                    "requested_duration_hours": 4,
                },
            )
            self.assertEqual(req.status_code, 201, req.text)
            req_id = req.json()["request_id"]
            self.assertEqual(
                client.post(
                    f"/api/v1/cell/inspection-requests/{req_id}/approve",
                    headers=ca_headers,
                    json={"decision_note": "Approved for single search"},
                ).status_code,
                200,
            )

            # In-scope j1 allowed + recorded in hq_inspection_access_logs
            self.assertEqual(client.get(f"/api/v1/intel/jobs/{j1['job_id']}", headers=hq_headers).status_code, 200)
            with client.app.state.db.connection() as conn:
                logs = conn.execute(
                    "SELECT * FROM hq_inspection_access_logs WHERE request_id = ?", (req_id,)
                ).fetchall()
                self.assertEqual(len(logs), 1)
                self.assertIn(j1["search_id"], logs[0]["search_ids_json"])

            # Out-of-scope j2 in SAME cell MUST be blocked (403)
            self.assertEqual(client.get(f"/api/v1/intel/jobs/{j2['job_id']}", headers=hq_headers).status_code, 403)

            # Read-only HQ inspector MUST be blocked from cancelling even in-scope Cell job (403)
            self.assertEqual(
                client.post(f"/api/v1/intel/jobs/{j1['job_id']}/cancel", headers=hq_headers).status_code,
                403,
            )

            # Revoking the inspection immediately revokes access to j1
            self.assertEqual(
                client.post(
                    f"/api/v1/cell/inspection-requests/{req_id}/revoke",
                    headers=ca_headers,
                    json={"reason": "Audit concluded"},
                ).status_code,
                200,
            )
            self.assertEqual(client.get(f"/api/v1/intel/jobs/{j1['job_id']}", headers=hq_headers).status_code, 403)

    def test_audit_fix_02_default_dns_ssrf_check_and_worker_hardening(self):
        from unittest.mock import patch
        from app.intel.workers import validate_external_target_not_private
        from app.osint.base import SSRFBlockedError

        # Live default DNS check (dns_resolver=None) must block domains resolving to private/loopback/metadata IPs
        for bad_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fc00::1"):
            with patch("app.intel.workers.resolve_host_ips", return_value=[bad_ip]):
                with self.assertRaises(SSRFBlockedError):
                    validate_external_target_not_private("domain", "public-looking.example")

        # Worker-side hardening: CLI flag injection, private IP blocking, and nonce replay prevention
        repo_root = Path(__file__).resolve().parents[2]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from workers import tool_worker

        os.environ["WORKER_SHARED_SECRET"] = "audit-worker-secret"
        tool_worker._SEEN_NONCES.clear()
        w_client = TestClient(tool_worker.app)

        def signed_headers(body_bytes: bytes, nonce: str) -> dict[str, str]:
            ts = str(int(time.time()))
            sig = compute_worker_signature("audit-worker-secret", ts, body_bytes, nonce=nonce)
            return {
                "Content-Type": "application/json",
                "X-CIA-Timestamp": ts,
                "X-CIA-Nonce": nonce,
                "X-CIA-Signature": sig,
            }

        # 1. CLI flag injection rejected (400)
        flag_body = json.dumps({"domain": "-config=/etc/passwd"}).encode("utf-8")
        r_flag = w_client.post(
            "/v1/subfinder/enumerate",
            content=flag_body,
            headers=signed_headers(flag_body, "nonce_flag_test_0001"),
        )
        self.assertEqual(r_flag.status_code, 400)

        # 2. Private IP target rejected on worker side (403)
        priv_body = json.dumps({"target": "169.254.169.254"}).encode("utf-8")
        r_priv = w_client.post(
            "/v1/bbot/scan",
            content=priv_body,
            headers=signed_headers(priv_body, "nonce_priv_test_0002"),
        )
        self.assertEqual(r_priv.status_code, 403)

        # 3. Replayed nonce within 300s window rejected (401)
        replay_body = json.dumps({"domain": "-invalid"}).encode("utf-8")
        hdrs = signed_headers(replay_body, "nonce_replay_test_0003")
        r_first = w_client.post("/v1/subfinder/enumerate", content=replay_body, headers=hdrs)
        self.assertEqual(r_first.status_code, 400)  # Signature accepted, target rejected
        r_replay = w_client.post("/v1/subfinder/enumerate", content=replay_body, headers=hdrs)
        self.assertEqual(r_replay.status_code, 401)

    def test_audit_fix_03_duplicate_upstream_origin_not_counted_as_independent_corroboration(self):
        # Repeated copies of crtsh via osint:domain:crtsh, subfinder (crtsh), and bbot:crt
        e1 = NormalizedEvidenceRecord(
            evidence_id="EVID-DUP1", search_id="CIA-OSINT-2026-000101", case_id=None,
            cyber_cell_id="CELL-1", officer_id="OFF-1",
            source_tool="osint:domain:crtsh", source_type="passive_osint", source_url="https://crt.sh",
            target_identifier="ex***om", target_type="domain",
            observed_entity_type="subdomain", observed_entity_value="dup.example.com",
            finding_summary="crt.sh observed dup.example.com",
            raw_reference_hash=compute_raw_reference_hash({"s": 1}),
            collected_at="2026-12-18T10:00:00+00:00", event_timestamp=None,
            confidence_score=0.55, verification_status="unverified",
            classification="unverified_indicator", false_positive_risk="medium",
            metadata={"upstream_source": "crtsh"},
        )
        e2 = NormalizedEvidenceRecord(
            evidence_id="EVID-DUP2", search_id="CIA-OSINT-2026-000101", case_id=None,
            cyber_cell_id="CELL-1", officer_id="OFF-1",
            source_tool="subfinder:passive", source_type="passive_recon_worker", source_url="worker://subfinder",
            target_identifier="ex***om", target_type="domain",
            observed_entity_type="subdomain", observed_entity_value="dup.example.com",
            finding_summary="subfinder observed dup.example.com via crtsh",
            raw_reference_hash=compute_raw_reference_hash({"s": 2}),
            collected_at="2026-12-18T10:00:01+00:00", event_timestamp=None,
            confidence_score=0.55, verification_status="unverified",
            classification="unverified_indicator", false_positive_risk="medium",
            metadata={"passive_sources": ["crtsh"]},
        )
        e3 = NormalizedEvidenceRecord(
            evidence_id="EVID-DUP3", search_id="CIA-OSINT-2026-000101", case_id=None,
            cyber_cell_id="CELL-1", officer_id="OFF-1",
            source_tool="bbot:crt", source_type="passive_recon_worker", source_url="worker://bbot",
            target_identifier="ex***om", target_type="domain",
            observed_entity_type="subdomain", observed_entity_value="dup.example.com",
            finding_summary="bbot crt observed dup.example.com",
            raw_reference_hash=compute_raw_reference_hash({"s": 3}),
            collected_at="2026-12-18T10:00:02+00:00", event_timestamp=None,
            confidence_score=0.55, verification_status="unverified",
            classification="unverified_indicator", false_positive_risk="medium",
            metadata={"bbot_module": "crt"},
        )
        res_same = correlate_evidence(target_type="domain", target_value="example.com", evidence_items=[e1, e2, e3])
        self.assertEqual(len(res_same.corroborated_entities), 0)

        # Adding a truly independent origin (opencti:stix2) MUST corroborate
        e4 = NormalizedEvidenceRecord(
            evidence_id="EVID-IND4", search_id="CIA-OSINT-2026-000101", case_id=None,
            cyber_cell_id="CELL-1", officer_id="OFF-1",
            source_tool="opencti:stix2", source_type="threat_intel_platform", source_url="https://opencti.local",
            target_identifier="ex***om", target_type="domain",
            observed_entity_type="subdomain", observed_entity_value="dup.example.com",
            finding_summary="OpenCTI observed dup.example.com",
            raw_reference_hash=compute_raw_reference_hash({"s": 4}),
            collected_at="2026-12-18T10:00:03+00:00", event_timestamp=None,
            confidence_score=0.70, verification_status="unverified",
            classification="unverified_indicator", false_positive_risk="medium",
            metadata={},
        )
        res_ind = correlate_evidence(target_type="domain", target_value="example.com", evidence_items=[e1, e2, e4])
        self.assertEqual(len(res_ind.corroborated_entities), 1)
        self.assertEqual(
            set(res_ind.corroborated_entities[0]["independent_origins"]),
            {"upstream:crtsh", "platform:opencti"},
        )

    def test_audit_fix_04_stix_2_1_bundle_spec_compliance(self):
        from app.intel.correlation import CorrelatedRelationship

        with tempfile.TemporaryDirectory() as tmp:
            client = self._build_client(tmp, configure_engines=True)
            sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")
            seed_inv = client.post(
                "/api/v1/intel/investigate",
                headers=sa_headers,
                json={"target_value": "2606:2800:220:1:248:1893:25c8:1946", "modules": ["opencti"]},
            ).json()
            real_ev_id = seed_inv["evidence"][0]["evidence_id"]
            kg = client.app.state.intel_orchestrator.kg

            sha256_val = "a" * 64
            evs = [
                NormalizedEvidenceRecord(
                    evidence_id="EVID-STIX1", search_id="CIA-OSINT-2026-000201", case_id=None,
                    cyber_cell_id=None, officer_id="HQ-1", source_tool="opencti:stix2",
                    source_type="threat_intel_platform", source_url="https://opencti.local",
                    target_identifier="26***46", target_type="ip",
                    observed_entity_type="ip", observed_entity_value="2606:2800:220:1:248:1893:25c8:1946",
                    finding_summary="IPv6 observable", raw_reference_hash=compute_raw_reference_hash({"v": 1}),
                    collected_at="2026-12-18T10:00:00+00:00", event_timestamp=None,
                    confidence_score=0.80, verification_status="corroborated",
                    classification="corroborated_indicator", false_positive_risk="low",
                ),
                NormalizedEvidenceRecord(
                    evidence_id="EVID-STIX2", search_id="CIA-OSINT-2026-000201", case_id=None,
                    cyber_cell_id=None, officer_id="HQ-1", source_tool="misp:attributes",
                    source_type="threat_intel_platform", source_url="https://misp.local",
                    target_identifier="aa***aa", target_type="file_hash",
                    observed_entity_type="file_hash", observed_entity_value=sha256_val,
                    finding_summary="SHA256 observable", raw_reference_hash=compute_raw_reference_hash({"v": 2}),
                    collected_at="2026-12-18T10:00:01+00:00", event_timestamp=None,
                    confidence_score=0.82, verification_status="corroborated",
                    classification="corroborated_indicator", false_positive_risk="low",
                ),
                NormalizedEvidenceRecord(
                    evidence_id="EVID-STIX3", search_id="CIA-OSINT-2026-000201", case_id=None,
                    cyber_cell_id=None, officer_id="HQ-1", source_tool="osint:username",
                    source_type="passive_osint", source_url="https://example.com",
                    target_identifier="al***99", target_type="username",
                    observed_entity_type="username", observed_entity_value="alias_99",
                    finding_summary="Username observable", raw_reference_hash=compute_raw_reference_hash({"v": 3}),
                    collected_at="2026-12-18T10:00:02+00:00", event_timestamp=None,
                    confidence_score=0.50, verification_status="unverified",
                    classification="unverified_indicator", false_positive_risk="medium",
                ),
            ]
            rel = CorrelatedRelationship(
                source_entity_type="ip",
                source_entity_value="2606:2800:220:1:248:1893:25c8:1946",
                target_entity_type="file_hash",
                target_entity_value=sha256_val,
                relationship_type="observed_associated_with",
                originating_evidence_id=real_ev_id,
                supporting_sources=["opencti:stix2", "misp:attributes"],
                observed_at="2026-12-18T10:00:01+00:00",
                confidence_score=0.80,
                verification_status="corroborated",
            )
            with client.app.state.db.connection() as conn:
                kg.persist_correlated_graph(
                    conn,
                    cyber_cell_id=None, case_id=None,
                    target_type="ip", target_value="2606:2800:220:1:248:1893:25c8:1946",
                    masked_target="26***46", evidence_items=evs, relationships=[rel],
                )
            bundle = client.get("/api/v1/intel/graph/stix", headers=sa_headers).json()
            self.assertEqual(set(bundle.keys()), {"type", "id", "objects"})
            self.assertEqual(bundle["type"], "bundle")
            by_type = {o["type"]: o for o in bundle["objects"]}
            self.assertIn("ipv6-addr", by_type)
            self.assertEqual(by_type["ipv6-addr"]["value"], "2606:2800:220:1:248:1893:25c8:1946")
            self.assertIn("file", by_type)
            self.assertNotIn("value", by_type["file"])
            self.assertEqual(by_type["file"]["hashes"], {"SHA-256": sha256_val})
            self.assertIn("user-account", by_type)
            self.assertNotIn("value", by_type["user-account"])
            self.assertEqual(by_type["user-account"]["account_login"], "alias_99")
            self.assertIn("relationship", by_type)
            self.assertTrue(by_type["relationship"]["created"].endswith("Z"))
            self.assertTrue(by_type["relationship"]["modified"].endswith("Z"))

    def test_audit_fix_05_controlled_local_end_to_end_with_real_tool_worker_app(self):
        """Audit 6: Full 10-step controlled E2E test wiring the real FastAPI tool_worker.py app."""
        from types import SimpleNamespace
        from unittest.mock import patch

        repo_root = Path(__file__).resolve().parents[2]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from workers import tool_worker

        os.environ["WORKER_SHARED_SECRET"] = "worker-super-secret"
        tool_worker._SEEN_NONCES.clear()
        worker_test_client = TestClient(tool_worker.app)

        def real_worker_bridge(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "subfinder.worker.local" in url or "bbot.worker.local" in url:
                # Forward to the real workers/tool_worker.py FastAPI app
                path = request.url.path
                resp = worker_test_client.request(
                    request.method,
                    path,
                    content=request.content,
                    headers=dict(request.headers),
                )
                return httpx.Response(resp.status_code, content=resp.content, headers=dict(resp.headers))
            return _make_full_mock_worker_transport()(request)

        def fake_subprocess(cmd, **_kwargs):
            if cmd[0] == "subfinder":
                out = "\n".join([
                    json.dumps({"host": "portal.example.com", "sources": ["crtsh"]}),
                    json.dumps({"host": "api.example.com", "sources": ["virustotal"]}),
                ])
                return SimpleNamespace(stdout=out, stderr="", returncode=0)
            if cmd[0] == "bbot":
                out = "\n".join([
                    json.dumps({"type": "DNS_NAME", "data": "api.example.com", "module": "certspotter"}),
                    json.dumps({"type": "IP_ADDRESS", "data": "93.184.216.34", "module": "dnsresolve"}),
                ])
                return SimpleNamespace(stdout=out, stderr="", returncode=0)
            return SimpleNamespace(stdout="", stderr="", returncode=1)

        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch("workers.tool_worker.shutil.which", return_value="/usr/local/bin/stub"),
                patch("workers.tool_worker.subprocess.run", side_effect=fake_subprocess),
                patch("workers.tool_worker._resolve_ips", return_value=["93.184.216.34"]),
            ):
                client = self._build_client(tmp, configure_engines=True, worker_handler=real_worker_bridge)
                sa_headers = self._login(client, "superadmin@cyberintel.gov.in", "SuperStrongTestPassword!2026")

                # Step 1 & 2: Preview plan
                plan = client.post("/api/v1/intel/plan", headers=sa_headers, json={"target_value": "example.com"})
                self.assertEqual(plan.status_code, 200)
                self.assertEqual(plan.json()["target_type"], "domain")

                # Step 3–9: Execute full investigation through real HMAC+nonce tool_worker.py
                inv = client.post(
                    "/api/v1/intel/investigate",
                    headers=sa_headers,
                    json={"target_value": "example.com", "modules": ["subfinder", "bbot", "opencti"]},
                )
                self.assertEqual(inv.status_code, 200, inv.text)
                data = inv.json()
                self.assertEqual(data["status"], "completed")
                self.assertTrue(data["search_id"].startswith("CIA-OSINT-"))
                self.assertIn("api.example.com", {c["entity_value"] for c in data["corroborated_entities"]})
                self.assertGreaterEqual(len(data["report"]["timeline"]), data["evidence_count"])
                self.assertEqual(len(data["report"]["integrity_sha256"]), 64)

                # Step 10: Verify KG persisted
                kg = client.get("/api/v1/intel/graph?entity_value=example.com", headers=sa_headers)
                self.assertEqual(kg.status_code, 200)
                self.assertGreaterEqual(kg.json()["entities_count"], 3)

if __name__ == "__main__":
    unittest.main()
