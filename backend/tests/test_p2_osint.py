"""Comprehensive P2 OSINT Intelligence Engine test suite.

Covers:
1. Strict identifier validation & canonical normalization (domain, IP SSRF guard, email, username, phone E.164, URL).
2. ControlledToolRunner allowlist enforcement, unsafe arg rejection, missing binary handling.
3. Mocked HTTP transport tests for domain, username, email, IP, web, phone, and mock providers (incl. key-gated vs configured & error handling).
4. Full E2E API workflow on SQLite: plan -> multi-provider run (partial failure tolerance) -> mock run -> retry/cancel -> observation verify -> Evidence Vault (SHA-256, duplicate detection, tamper detection -> 409) -> correlation graph (disclaimer & match_strength) -> timeline -> JSON & PDF reports -> cross-case 403 & security alert.
5. Opt-in live public-source smoke test (RUN_LIVE_OSINT_TESTS=1) against safe public targets (example.com, 93.184.216.34, octocat, +919800000000).
6. Live PostgreSQL 15 integration test (TEST_POSTGRES_URL) applying migrations 001+002+003 and verifying full OSINT workflow + concurrent ID generation on PG15.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.audit import verify_audit_chain
from app.config import Settings
from app.database import Database
from app.main import create_app
from app.osint.base import ErrorClass, ExecutionStatus, ProviderContext
from app.osint.providers.email import EmailDNSAuthProvider, HIBPEmailProvider
from app.osint.providers.ip import (
    AbuseIPDBProvider,
    GreyNoiseIPProvider,
    IPInfoProvider,
    IPRDAPProvider,
    IPWhoisGeoProvider,
    VirusTotalIPDomainProvider,
)
from app.osint.providers.mock_provider import ControlledMockProvider
from app.osint.providers.phone import PhoneNumbersProvider
from app.osint.providers.username import GitHubUsernameProvider, GitLabUsernameProvider
from app.osint.providers.web import (
    GoogleCSEProvider,
    URLScanProvider,
    WaybackMachineProvider,
    WebPageMetadataProvider,
)
from app.osint.tool_runner import ControlledToolRunner
from app.osint.validators import normalize_identifier

PG_URL = os.getenv("TEST_POSTGRES_URL", "")
RUN_LIVE = os.getenv("RUN_LIVE_OSINT_TESTS", "0") == "1"


def _public_dns_resolver(host: str, _port: int) -> list[str]:
    if host.endswith(".local") or host == "localhost" or host == "127.0.0.1":
        return ["127.0.0.1"]
    return ["93.184.216.34"]


def _build_mock_transport(ct_status: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        host = (request.headers.get("host") or request.url.host or "").split(":")[0].lower()

        if host == "rdap.org" and "/domain/" in url:
            return httpx.Response(
                200,
                json={
                    "ldhName": "EXAMPLE.COM",
                    "handle": "2336799_DOMAIN_COM-VRSN",
                    "status": ["client delete prohibited"],
                    "nameservers": [
                        {"ldhName": "a.iana-servers.net"},
                        {"ldhName": "b.iana-servers.net"},
                    ],
                    "events": [
                        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                    ],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]],
                        }
                    ],
                },
            )

        if host == "dns.google":
            qtype = request.url.params.get("type", "A")
            name = request.url.params.get("name", "example.com")
            if qtype == "A":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 1, "data": "93.184.216.34"}]})
            if qtype == "MX":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 15, "data": "10 mail.example.com."}]})
            if qtype == "TXT":
                if name.startswith("_dmarc."):
                    return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject;"'}]})
                return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 16, "data": '"v=spf1 -all"'}]})
            if qtype == "NS":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 2, "data": "a.iana-servers.net."}]})
            return httpx.Response(200, json={"Status": 0, "Answer": []})

        if host == "crt.sh":
            if ct_status != 200:
                return httpx.Response(ct_status, text="Bad Gateway")
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 1001,
                        "common_name": "www.example.com",
                        "name_value": "www.example.com\napi.example.com",
                        "issuer_name": "C=US, O=DigiCert Inc",
                        "entry_timestamp": "2026-01-15T10:00:00",
                        "not_before": "2026-01-15T00:00:00",
                        "not_after": "2027-01-15T23:59:59",
                    }
                ],
            )

        if host == "api.github.com":
            if "/users/missing-user-404" in url:
                return httpx.Response(404, json={"message": "Not Found"})
            if "/users/rate-limited" in url:
                return httpx.Response(403, json={"message": "API rate limit exceeded"}, headers={"x-ratelimit-remaining": "0"})
            return httpx.Response(
                200,
                json={
                    "login": "octocat",
                    "name": "The Octocat",
                    "html_url": "https://github.com/octocat",
                    "public_repos": 8,
                    "followers": 1000,
                    "created_at": "2011-01-25T18:44:36Z",
                    "bio": "GitHub mascot",
                },
            )

        if host == "gitlab.com":
            return httpx.Response(
                200,
                json=[
                    {
                        "username": "octocat",
                        "name": "Octo Cat",
                        "state": "active",
                        "web_url": "https://gitlab.com/octocat",
                    }
                ],
            )

        if host == "haveibeenpwned.com":
            return httpx.Response(
                200,
                json=[{"Name": "ExampleBreach", "BreachDate": "2024-05-01", "DataClasses": ["Email addresses"]}],
            )

        if host == "rdap.org" and "/ip/" in url:
            return httpx.Response(
                200,
                json={"name": "EDGECAST-NETBLK", "handle": "NET-93-184-216-0-1", "country": "US", "startAddress": "93.184.216.0", "endAddress": "93.184.216.255"},
            )

        if host == "ipwho.is":
            return httpx.Response(
                200,
                json={"success": True, "ip": "93.184.216.34", "country": "United States", "city": "Norwell", "isp": "Edgecast", "connection": {"asn": 15133, "org": "Edgecast Inc."}},
            )

        if host == "ipinfo.io":
            return httpx.Response(200, json={"ip": "93.184.216.34", "country": "US", "org": "AS15133 Edgecast Inc."})

        if host == "api.abuseipdb.com":
            return httpx.Response(200, json={"data": {"ipAddress": "93.184.216.34", "abuseConfidenceScore": 0, "totalReports": 0}})

        if host == "www.virustotal.com":
            return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}}})

        if host == "api.greynoise.io":
            return httpx.Response(200, json={"ip": "93.184.216.34", "noise": False, "riot": True, "classification": "benign", "name": "Example"})

        if host == "archive.org":
            return httpx.Response(200, json={"url": "example.com", "archived_snapshots": {"closest": {"available": True, "url": "https://web.archive.org/web/20260101000000/http://example.com/", "timestamp": "20260101000000", "status": "200"}}})

        if host == "urlscan.io":
            return httpx.Response(200, json={"results": [{"task": {"time": "2026-01-10T00:00:00Z", "url": "https://example.com/"}, "page": {"domain": "example.com", "ip": "93.184.216.34", "title": "Example Domain"}, "result": "https://urlscan.io/result/abc"}]})

        if host == "www.googleapis.com":
            return httpx.Response(200, json={"items": [{"title": "Example Domain", "link": "https://example.com", "snippet": "Illustrative domain."}]})

        if host == "example.com":
            return httpx.Response(
                200,
                text="<html><head><title>Example Domain</title><meta name='description' content='Illustrative page'></head><body>Hello</body></html>",
                headers={"content-type": "text/html; charset=utf-8"},
            )

        return httpx.Response(404, json={"detail": f"Unmocked URL: {url}"})

    return httpx.MockTransport(handler)


def _make_settings(db_url: str, vault_dir: str, **overrides) -> Settings:
    params = dict(
        app_env="testing",
        database_url=db_url,
        jwt_secret_key="test-secret-key-at-least-32-characters-long-1234",
        bootstrap_super_admin_email="superadmin@agency.gov.in",
        bootstrap_super_admin_password="StrongTestPassword!99",
        bootstrap_must_rotate_password=False,
        evidence_vault_dir=vault_dir,
        cookie_secure=False,
        osint_http_timeout_seconds=8.0,
        osint_max_concurrency=4,
        osint_max_retries=1,
        osint_rate_limit_per_minute=100,
    )
    params.update(overrides)
    return Settings(**params)


def _register_and_approve(client: TestClient, admin_headers: dict[str, str], email: str, password: str, name: str, dept: str = "Unit-Alpha"):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": name,
            "designation": "Sub-Inspector",
            "jurisdiction": "Cyber Crime Unit",
            "department": dept,
            "badge_number": f"B-{name[:4].upper()}",
        },
    )
    assert r.status_code == 201, r.text
    user_id = r.json()["id"]
    ap = client.post(
        f"/api/v1/admin/officers/{user_id}/approve",
        headers=admin_headers,
        json={
            "role": "investigating_officer",
            "department": dept,
            "verification_note": "Verified badge for P2 automated test suite.",
        },
    )
    assert ap.status_code == 200, ap.text
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return user_id, {"Authorization": f"Bearer {token}"}


class OSINTUnitAndProviderTests(unittest.TestCase):
    def test_01_identifier_validators(self) -> None:
        self.assertEqual(normalize_identifier("domain", "https://EXAMPLE.COM./"), "example.com")
        self.assertEqual(normalize_identifier("email", "  Alice@Example.COM "), "alice@example.com")
        self.assertEqual(normalize_identifier("username", "@Octo_Cat-1"), "Octo_Cat-1")
        self.assertEqual(normalize_identifier("ip_address", "93.184.216.34"), "93.184.216.34")
        self.assertEqual(normalize_identifier("phone", "+91 98765 43210"), "+919876543210")
        self.assertEqual(normalize_identifier("social_url", "https://example.com/user"), "https://example.com/user")

        for bad_type, bad_val in [
            ("domain", "localhost"),
            ("domain", "secret.internal"),
            ("ip_address", "127.0.0.1"),
            ("ip_address", "10.0.0.5"),
            ("ip_address", "169.254.169.254"),
            ("ip_address", "::ffff:127.0.0.1"),
            ("email", "not-an-email"),
            ("username", "bad user!;$()"),
            ("social_url", "ftp://example.com/file"),
            ("social_url", "https://user:pass@example.com/"),
        ]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad_type}={bad_val}"):
                normalize_identifier(bad_type, bad_val)

    def test_02_tool_runner_allowlist_and_safety(self) -> None:
        runner = ControlledToolRunner(default_timeout=5.0)
        with self.assertRaises(ValueError):
            runner.run("rm", ["-rf", "/"])

        try:
            res_bad_arg = runner.run("subfinder", ["-d", "example.com;id"])
            self.assertFalse(res_bad_arg.ok)
            self.assertTrue(
                "unsafe" in (res_bad_arg.error or "").lower()
                or "not installed" in (res_bad_arg.error or "").lower()
            )
        except ValueError as exc:
            self.assertIn("invalid", str(exc).lower())

        tools = runner.health_all()
        ids = {t["tool_id"] for t in tools}
        self.assertTrue({"subfinder", "dnsx", "amass", "maigret", "sherlock", "theharvester"}.issubset(ids))

    def test_03_all_providers_mocked_and_key_gating(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings_no_keys = _make_settings(f"sqlite:///{tmp}/t.db", f"{tmp}/v")
            settings_with_keys = _make_settings(
                f"sqlite:///{tmp}/t.db",
                f"{tmp}/v",
                hibp_api_key="k",
                ipinfo_token="k",
                abuseipdb_api_key="k",
                virustotal_api_key="k",
                greynoise_api_key="k",
                google_cse_api_key="k",
                google_cse_cx="cx",
            )
            transport = _build_mock_transport()

            with httpx.Client(transport=transport) as client:
                ctx_no_keys = ProviderContext(settings=settings_no_keys, http_client=client, dns_resolver=_public_dns_resolver)
                ctx_keys = ProviderContext(settings=settings_with_keys, http_client=client, dns_resolver=_public_dns_resolver)

                # Unconfigured key-gated providers report not_configured
                for p in (HIBPEmailProvider(), IPInfoProvider(), AbuseIPDBProvider(), VirusTotalIPDomainProvider(), GreyNoiseIPProvider(), GoogleCSEProvider()):
                    h = p.health(settings_no_keys)
                    self.assertEqual(h.status, "not_configured", p.name)
                    self.assertFalse(h.configured, p.name)

                # Username (OK, 404, GitLab)
                gh = GitHubUsernameProvider().execute("username", "octocat", ctx_no_keys)
                self.assertEqual(gh.status, ExecutionStatus.OK)
                self.assertTrue(gh.observations)
                gh404 = GitHubUsernameProvider().execute("username", "missing-user-404", ctx_no_keys)
                self.assertEqual(gh404.status, ExecutionStatus.NO_DATA)
                gl = GitLabUsernameProvider().execute("username", "octocat", ctx_no_keys)
                self.assertEqual(gl.status, ExecutionStatus.OK)

                # Email DNS & HIBP mocked
                em = EmailDNSAuthProvider().execute("email", "alice@example.com", ctx_no_keys)
                self.assertEqual(em.status, ExecutionStatus.OK)
                hibp = HIBPEmailProvider().execute("email", "alice@example.com", ctx_keys)
                self.assertEqual(hibp.status, ExecutionStatus.OK)

                # IP providers
                for prov in (IPRDAPProvider(), IPWhoisGeoProvider()):
                    r = prov.execute("ip_address", "93.184.216.34", ctx_no_keys)
                    self.assertEqual(r.status, ExecutionStatus.OK, prov.name)
                for prov in (IPInfoProvider(), AbuseIPDBProvider(), VirusTotalIPDomainProvider(), GreyNoiseIPProvider()):
                    r = prov.execute("ip_address", "93.184.216.34", ctx_keys)
                    self.assertEqual(r.status, ExecutionStatus.OK, prov.name)

                # Web providers + SSRF check
                wb = WaybackMachineProvider().execute("domain", "example.com", ctx_no_keys)
                self.assertEqual(wb.status, ExecutionStatus.OK)
                us = URLScanProvider().execute("domain", "example.com", ctx_no_keys)
                self.assertEqual(us.status, ExecutionStatus.OK)
                meta = WebPageMetadataProvider().execute("social_url", "https://example.com", ctx_no_keys)
                self.assertEqual(meta.status, ExecutionStatus.OK)
                ssrf = WebPageMetadataProvider().execute("social_url", "https://internal.local/admin", ctx_no_keys)
                self.assertEqual(ssrf.error_class, ErrorClass.SSRF_BLOCKED)
                cse = GoogleCSEProvider().execute("domain", "example.com", ctx_keys)
                self.assertEqual(cse.status, ExecutionStatus.OK)

                # Phone (offline real python-phonenumbers)
                ph = PhoneNumbersProvider().execute("phone", "+919876543210", ctx_no_keys)
                self.assertEqual(ph.status, ExecutionStatus.OK)
                self.assertEqual(ph.observations[0].normalized.get("e164"), "+919876543210")

                # Controlled Mock Provider
                mk = ControlledMockProvider().execute("domain", "example.com", ctx_no_keys)
                self.assertEqual(mk.source_type, "mock")
                self.assertEqual(mk.observations[0].data_status, "mock")


class OSINTWorkflowAPITests(unittest.TestCase):
    def test_01_full_e2e_workflow_partial_failure_vault_graph_reports_and_rbac(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(f"sqlite:///{tmp}/osint.db", f"{tmp}/vault")
            # Simulate crt.sh returning HTTP 502 while RDAP and DNS succeed -> partial results!
            transport = _build_mock_transport(ct_status=502)
            app = create_app(
                settings,
                osint_http_client_factory=lambda: httpx.Client(transport=transport, follow_redirects=False),
                osint_dns_resolver=_public_dns_resolver,
            )

            with TestClient(app) as client:
                admin_login = client.post(
                    "/api/v1/auth/login",
                    json={"email": settings.bootstrap_super_admin_email, "password": settings.bootstrap_super_admin_password},
                )
                assert admin_login.status_code == 200
                admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

                _u1, owner_headers = _register_and_approve(client, admin_headers, "owner@agency.gov.in", "OwnerPass!1234", "Owner One", "Unit-A")
                _u2, other_headers = _register_and_approve(client, admin_headers, "other@agency.gov.in", "OtherPass!1234", "Other Two", "Unit-B")

                # Provider registry check
                prov_res = client.get("/api/v1/osint/providers", headers=owner_headers)
                self.assertEqual(prov_res.status_code, 200)
                self.assertGreaterEqual(len(prov_res.json()["providers"]), 20)
                self.assertIn("cli_tools", prov_res.json())

                # Create case
                case_res = client.post(
                    "/api/v1/investigations",
                    headers=owner_headers,
                    json={
                        "case_reference": "FIR-2026-P2-001",
                        "title": "Domain Intelligence Inquiry",
                        "identifier_type": "domain",
                        "identifier_value": "example.com",
                        "lawful_purpose": "Authorised OSINT validation inquiry for phishing complaint.",
                    },
                )
                self.assertEqual(case_res.status_code, 201, case_res.text)
                case_id = case_res.json()["case_id"]

                # Preview plan
                plan_res = client.post(
                    "/api/v1/osint/plan",
                    headers=owner_headers,
                    json={"identifier_type": "domain", "identifier_value": "EXAMPLE.COM.", "providers": ["domain_rdap", "domain_dns", "domain_ct"]},
                )
                self.assertEqual(plan_res.status_code, 200, plan_res.text)
                self.assertEqual(plan_res.json()["normalized_target"], "example.com")

                # Execute multi-provider run (RDAP OK, DNS OK, CT 502)
                run_res = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=owner_headers,
                    json={"providers": ["domain_rdap", "domain_dns", "domain_ct"]},
                )
                self.assertEqual(run_res.status_code, 201, run_res.text)
                run_data = run_res.json()
                self.assertIn(run_data["status"], ("partial", "completed"))
                self.assertGreater(len(run_data["observations"]), 0)
                exec_map = {e["provider_name"]: e["status"] for e in run_data["provider_executions"]}
                self.assertEqual(exec_map["domain_rdap"], "ok")
                self.assertEqual(exec_map["domain_dns"], "ok")
                self.assertEqual(exec_map["domain_ct"], "error")

                # Retry & cancel endpoints
                retry_res = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs/{run_data['run_id']}/retry",
                    headers=owner_headers,
                )
                self.assertEqual(retry_res.status_code, 201)
                cancel_res = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs/{retry_res.json()['run_id']}/cancel",
                    headers=owner_headers,
                )
                self.assertEqual(cancel_res.status_code, 200)
                self.assertTrue(cancel_res.json()["cancel_requested"])

                # Controlled mock run explicitly marked mock
                mock_res = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=owner_headers,
                    json={"identifier_type": "domain", "identifier_value": "example.com", "use_mock": True},
                )
                self.assertEqual(mock_res.status_code, 201, mock_res.text)
                self.assertTrue(mock_res.json()["use_mock"])
                self.assertEqual(mock_res.json()["observations"][0]["source_type"], "mock")
                self.assertEqual(mock_res.json()["observations"][0]["data_status"], "mock")

                # Verify observation
                obs_list = client.get(f"/api/v1/investigations/{case_id}/observations", headers=owner_headers).json()
                self.assertGreater(len(obs_list), 0)
                obs_id = obs_list[0]["id"]
                ver_res = client.patch(
                    f"/api/v1/investigations/{case_id}/observations/{obs_id}/verify",
                    headers=owner_headers,
                    json={"verification_status": "verified", "note": "Cross-checked against IANA."},
                )
                self.assertEqual(ver_res.status_code, 200)
                self.assertEqual(ver_res.json()["verification_status"], "verified")

                # Evidence Vault: manual upload, duplicate detection, SHA-256 verify, download, tamper detection
                ev1 = client.post(
                    f"/api/v1/investigations/{case_id}/evidence",
                    headers=owner_headers,
                    json={
                        "artifact_name": "whois-note.txt",
                        "artifact_type": "public_note",
                        "content_type": "text/plain",
                        "content_text": "Public WHOIS note for example.com",
                        "source_name": "Manual Analyst Entry",
                    },
                )
                self.assertEqual(ev1.status_code, 201, ev1.text)
                ev1_data = ev1.json()
                self.assertFalse(ev1_data["is_duplicate"])
                expected_hash = hashlib.sha256(b"Public WHOIS note for example.com").hexdigest()
                self.assertEqual(ev1_data["sha256_hash"], expected_hash)

                ev2 = client.post(
                    f"/api/v1/investigations/{case_id}/evidence",
                    headers=owner_headers,
                    json={
                        "artifact_name": "whois-note-copy.txt",
                        "artifact_type": "public_note",
                        "content_type": "text/plain",
                        "content_text": "Public WHOIS note for example.com",
                        "source_name": "Manual Analyst Entry",
                    },
                )
                self.assertEqual(ev2.status_code, 201)
                self.assertTrue(ev2.json()["is_duplicate"])
                self.assertEqual(ev2.json()["duplicate_of_evidence_id"], ev1_data["evidence_id"])

                ev_ver = client.get(f"/api/v1/investigations/{case_id}/evidence/{ev1_data['evidence_id']}/verify", headers=owner_headers)
                self.assertEqual(ev_ver.status_code, 200)
                self.assertTrue(ev_ver.json()["intact"])

                ev_dl = client.get(f"/api/v1/investigations/{case_id}/evidence/{ev1_data['evidence_id']}/download", headers=owner_headers)
                self.assertEqual(ev_dl.status_code, 200)
                self.assertEqual(ev_dl.content, b"Public WHOIS note for example.com")

                # Graph & Timeline
                graph = client.get(f"/api/v1/investigations/{case_id}/graph", headers=owner_headers)
                self.assertEqual(graph.status_code, 200)
                self.assertGreater(len(graph.json()["nodes"]), 0)
                self.assertTrue(graph.json()["disclaimer"])

                timeline = client.get(f"/api/v1/investigations/{case_id}/timeline", headers=owner_headers)
                self.assertEqual(timeline.status_code, 200)
                self.assertGreater(len(timeline.json()["events"]), 0)

                # JSON & PDF Reports
                rj = client.get(f"/api/v1/investigations/{case_id}/reports/json", headers=owner_headers)
                self.assertEqual(rj.status_code, 200)
                parsed_rj = json.loads(rj.content.decode("utf-8"))
                self.assertIn("integrity_sha256", parsed_rj)
                self.assertEqual(parsed_rj["case"]["case_id"], case_id)

                rp = client.get(f"/api/v1/investigations/{case_id}/reports/pdf", headers=owner_headers)
                self.assertEqual(rp.status_code, 200)
                self.assertTrue(rp.content.startswith(b"%PDF-1.4"))
                self.assertIn(b"%%EOF", rp.content)

                # Simulate disk tampering of evidence blob -> verify detects tamper & download returns 409
                blob_path = Path(settings.evidence_vault_dir) / expected_hash[:2] / expected_hash
                os.chmod(blob_path, 0o644)
                blob_path.write_bytes(b"TAMPERED CONTENT")
                ev_tamper = client.get(f"/api/v1/investigations/{case_id}/evidence/{ev1_data['evidence_id']}/verify", headers=owner_headers)
                self.assertEqual(ev_tamper.status_code, 200)
                self.assertFalse(ev_tamper.json()["intact"])
                ev_dl_tamper = client.get(f"/api/v1/investigations/{case_id}/evidence/{ev1_data['evidence_id']}/download", headers=owner_headers)
                self.assertEqual(ev_dl_tamper.status_code, 409)

                # Cross-case isolation: unrelated officer denied (403) on ALL case-scoped P2 GET/POST/PATCH endpoints
                for path in (
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    f"/api/v1/investigations/{case_id}/osint/runs/{run_data['run_id']}",
                    f"/api/v1/investigations/{case_id}/observations",
                    f"/api/v1/investigations/{case_id}/evidence",
                    f"/api/v1/investigations/{case_id}/evidence/{ev1_data['evidence_id']}/verify",
                    f"/api/v1/investigations/{case_id}/evidence/{ev1_data['evidence_id']}/download",
                    f"/api/v1/investigations/{case_id}/graph",
                    f"/api/v1/investigations/{case_id}/timeline",
                    f"/api/v1/investigations/{case_id}/reports/json",
                    f"/api/v1/investigations/{case_id}/reports/pdf",
                ):
                    deny = client.get(path, headers=other_headers)
                    self.assertEqual(deny.status_code, 403, f"Expected 403 for GET {path}, got {deny.status_code}")

                for path, body in (
                    (f"/api/v1/investigations/{case_id}/osint/runs", {"providers": ["domain_rdap"]}),
                    (f"/api/v1/investigations/{case_id}/osint/runs/{run_data['run_id']}/cancel", None),
                    (f"/api/v1/investigations/{case_id}/osint/runs/{run_data['run_id']}/retry", None),
                    (
                        f"/api/v1/investigations/{case_id}/evidence",
                        {
                            "artifact_name": "unauth.txt",
                            "artifact_type": "public_note",
                            "content_type": "text/plain",
                            "content_text": "Should be denied",
                            "source_name": "Unauth",
                        },
                    ),
                ):
                    deny_post = client.post(path, headers=other_headers, json=body)
                    self.assertEqual(deny_post.status_code, 403, f"Expected 403 for POST {path}, got {deny_post.status_code}")

                deny_patch = client.patch(
                    f"/api/v1/investigations/{case_id}/observations/{obs_id}/verify",
                    headers=other_headers,
                    json={"verification_status": "rejected", "note": "Cross-case attempt"},
                )
                self.assertEqual(deny_patch.status_code, 403)

                # Confirm security alerts were emitted for unauthorized cross-case attempts
                with app.state.db.connection() as conn:
                    alert_count = conn.execute(
                        "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'investigation.unauthorized_case_access' AND severity = 'security_alert'"
                    ).fetchone()["c"]
                self.assertGreaterEqual(int(alert_count), 15)

                # Audit hash chain intact
                self.assertTrue(verify_audit_chain(app.state.db)["valid"])

    def test_02_timeout_unavailable_partial_and_failed_states(self) -> None:
        def flaky_handler(request: httpx.Request) -> httpx.Response:
            host = (request.headers.get("host") or request.url.host or "").split(":")[0].lower()
            if host == "crt.sh":
                raise httpx.ReadTimeout("Simulated upstream timeout", request=request)
            if host == "rdap.org" and "/domain/" in str(request.url):
                return httpx.Response(200, json={"ldhName": "EXAMPLE.COM", "nameservers": [], "events": [], "entities": []})
            return httpx.Response(503, text="Service Unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(f"sqlite:///{tmp}/states.db", f"{tmp}/vault")
            transport = httpx.MockTransport(flaky_handler)
            app = create_app(
                settings,
                osint_http_client_factory=lambda: httpx.Client(transport=transport, follow_redirects=False),
                osint_dns_resolver=_public_dns_resolver,
            )
            with TestClient(app) as client:
                admin_login = client.post(
                    "/api/v1/auth/login",
                    json={"email": settings.bootstrap_super_admin_email, "password": settings.bootstrap_super_admin_password},
                )
                assert admin_login.status_code == 200
                hdr = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
                case_id = client.post(
                    "/api/v1/investigations",
                    headers=hdr,
                    json={
                        "case_reference": "STATE-TEST-001",
                        "title": "Provider Error/Timeout/Partial States",
                        "identifier_type": "domain",
                        "identifier_value": "example.com",
                        "lawful_purpose": "Automated verification of timeout, unavailable, partial, and failed states.",
                    },
                ).json()["case_id"]

                # 1. Partial: rdap OK + ct timeout
                r_partial_to = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"providers": ["domain_rdap", "domain_ct"]},
                )
                self.assertEqual(r_partial_to.status_code, 201, r_partial_to.text)
                d_to = r_partial_to.json()
                self.assertEqual(d_to["status"], "partial")
                exec_to = {e["provider_name"]: e for e in d_to["provider_executions"]}
                self.assertEqual(exec_to["domain_rdap"]["status"], "ok")
                self.assertEqual(exec_to["domain_ct"]["status"], "error")
                self.assertEqual(exec_to["domain_ct"]["error_class"], "upstream_error")

                # 2. Partial: rdap OK + key-gated threat_virustotal not_configured (MUST be partial, NOT completed)
                r_partial_nc = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"providers": ["domain_rdap", "threat_virustotal"]},
                )
                self.assertEqual(r_partial_nc.status_code, 201, r_partial_nc.text)
                d_nc = r_partial_nc.json()
                self.assertEqual(d_nc["status"], "partial")
                exec_nc = {e["provider_name"]: e for e in d_nc["provider_executions"]}
                self.assertEqual(exec_nc["threat_virustotal"]["status"], "not_configured")

                # 3. Failed: only unavailable provider (crt.sh timeout) -> failed
                r_failed = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"providers": ["domain_ct"]},
                )
                self.assertEqual(r_failed.status_code, 201, r_failed.text)
                self.assertEqual(r_failed.json()["status"], "failed")


@unittest.skipUnless(RUN_LIVE, "Set RUN_LIVE_OSINT_TESTS=1 to run live public-source smoke tests.")
class LivePublicOSINTSmokeTests(unittest.TestCase):
    def test_live_safe_public_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(f"sqlite:///{tmp}/live.db", f"{tmp}/vault", osint_http_timeout_seconds=15.0)
            app = create_app(settings)
            with TestClient(app) as client:
                login = client.post(
                    "/api/v1/auth/login",
                    json={"email": settings.bootstrap_super_admin_email, "password": settings.bootstrap_super_admin_password},
                )
                assert login.status_code == 200
                hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
                case_id = client.post(
                    "/api/v1/investigations",
                    headers=hdr,
                    json={
                        "case_reference": "LIVE-SMOKE-001",
                        "title": "Live Public Source Validation",
                        "identifier_type": "domain",
                        "identifier_value": "example.com",
                        "lawful_purpose": "Live smoke verification of public RDAP, DNS, GitHub, IP, and Phone APIs.",
                    },
                ).json()["case_id"]

                # Domain: RDAP + DNS + CT (crt.sh may transiently 502; partial result is expected)
                dom = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "domain", "identifier_value": "example.com", "providers": ["domain_rdap", "domain_dns", "domain_ct"]},
                )
                self.assertEqual(dom.status_code, 201, dom.text)
                ex_map = {e["provider_name"]: e["status"] for e in dom.json()["provider_executions"]}
                self.assertEqual(ex_map["domain_rdap"], "ok", ex_map)
                self.assertEqual(ex_map["domain_dns"], "ok", ex_map)

                # Username: GitLab (live) + GitHub (ok or ssrf_blocked if sandbox proxies api.github.com to private IP)
                usr_gl = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "username", "identifier_value": "gitlab", "providers": ["username_gitlab"]},
                )
                self.assertEqual(usr_gl.status_code, 201, usr_gl.text)
                self.assertEqual(usr_gl.json()["provider_executions"][0]["status"], "ok")

                usr_gh = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "username", "identifier_value": "octocat", "providers": ["username_github"]},
                )
                self.assertEqual(usr_gh.status_code, 201, usr_gh.text)
                gh_ex = usr_gh.json()["provider_executions"][0]
                self.assertTrue(
                    gh_ex["status"] == "ok" or gh_ex["error_class"] == "ssrf_blocked",
                    gh_ex,
                )

                # Email DNS Auth (MX/SPF/DMARC)
                emr = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "email", "identifier_value": "security@example.com", "providers": ["email_dns_auth"]},
                )
                self.assertEqual(emr.status_code, 201, emr.text)
                self.assertEqual(emr.json()["provider_executions"][0]["status"], "ok")

                # Web: Wayback + urlscan
                wbr = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "domain", "identifier_value": "example.com", "providers": ["web_wayback", "web_urlscan"]},
                )
                self.assertEqual(wbr.status_code, 201, wbr.text)
                wb_ex = {e["provider_name"]: e["status"] for e in wbr.json()["provider_executions"]}
                self.assertEqual(wb_ex["web_wayback"], "ok", wb_ex)
                self.assertEqual(wb_ex["web_urlscan"], "ok", wb_ex)

                # IP: RDAP + ipwho
                ipr = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "ip_address", "identifier_value": "93.184.216.34", "providers": ["ip_rdap", "ip_ipwho"]},
                )
                self.assertEqual(ipr.status_code, 201, ipr.text)
                ip_ex = {e["provider_name"]: e["status"] for e in ipr.json()["provider_executions"]}
                self.assertIn("ok", ip_ex.values(), ip_ex)

                # Phone: offline phonenumbers
                phr = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"identifier_type": "phone", "identifier_value": "+919800000000", "providers": ["phone_libphonenumber"]},
                )
                self.assertEqual(phr.status_code, 201, phr.text)
                self.assertEqual(phr.json()["provider_executions"][0]["status"], "ok")


@unittest.skipUnless(PG_URL, "Set TEST_POSTGRES_URL to run live PostgreSQL 15 P2 OSINT tests.")
class LivePostgres15P2OSINTTests(unittest.TestCase):
    def test_01_postgres_migration_003_full_workflow_and_concurrent_ids(self) -> None:
        # Ensure clean slate independent of prior PG tests (e.g., test_14 in CI)
        reset_db = Database(PG_URL, pool_min_size=1, pool_max_size=4)
        reset_db.init_schema()
        with reset_db.connection() as conn:
            conn.execute(
                "TRUNCATE TABLE case_reports, timeline_events, intel_relationships, intel_entities, "
                "evidence_artifacts, osint_observations, provider_executions, osint_runs, "
                "investigations, sessions, login_attempts, request_nonces, officers RESTART IDENTITY CASCADE"
            )
            conn.execute("TRUNCATE TABLE officer_id_counters, case_id_counters, run_id_counters, evidence_id_counters")
            conn.execute("DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_logs")
            conn.execute("TRUNCATE TABLE audit_logs RESTART IDENTITY")
            conn.execute(
                "CREATE TRIGGER trg_audit_no_update BEFORE UPDATE OR DELETE ON audit_logs "
                "FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_tampering()"
            )
        reset_db.close()

        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(PG_URL, f"{tmp}/pgvault")
            transport = _build_mock_transport(ct_status=200)
            app = create_app(
                settings,
                osint_http_client_factory=lambda: httpx.Client(transport=transport, follow_redirects=False),
                osint_dns_resolver=_public_dns_resolver,
            )
            with TestClient(app) as client:
                with app.state.db.connection() as conn:
                    rows = conn.execute("SELECT filename FROM schema_migrations ORDER BY filename").fetchall()
                    names = [r["filename"] for r in rows]
                    self.assertIn("001_phase1_foundation.sql", names)
                    self.assertIn("002_p0_security_hardening.sql", names)
                    self.assertIn("003_osint_intelligence_engine.sql", names)

                # Concurrent run_id & evidence_id generation on real PostgreSQL 15
                def gen_pair(_i: int) -> tuple[str, str]:
                    with app.state.db.connection() as conn:
                        return (
                            app.state.db.generate_next_run_id(conn),
                            app.state.db.generate_next_evidence_id(conn),
                        )

                with ThreadPoolExecutor(max_workers=6) as pool:
                    pairs = list(pool.map(gen_pair, range(12)))
                self.assertEqual(len({p[0] for p in pairs}), 12)
                self.assertEqual(len({p[1] for p in pairs}), 12)

                # Full OSINT API workflow on PostgreSQL 15
                login = client.post(
                    "/api/v1/auth/login",
                    json={"email": settings.bootstrap_super_admin_email, "password": settings.bootstrap_super_admin_password},
                )
                assert login.status_code == 200
                hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
                case_id = client.post(
                    "/api/v1/investigations",
                    headers=hdr,
                    json={
                        "case_reference": "PG15-P2-001",
                        "title": "PostgreSQL 15 OSINT E2E",
                        "identifier_type": "domain",
                        "identifier_value": "example.com",
                        "lawful_purpose": "Automated PostgreSQL 15 OSINT migration and workflow check.",
                    },
                ).json()["case_id"]

                run_res = client.post(
                    f"/api/v1/investigations/{case_id}/osint/runs",
                    headers=hdr,
                    json={"providers": ["domain_rdap", "domain_dns", "domain_ct"]},
                )
                self.assertEqual(run_res.status_code, 201, run_res.text)
                self.assertEqual(run_res.json()["status"], "completed")

                graph = client.get(f"/api/v1/investigations/{case_id}/graph", headers=hdr)
                self.assertEqual(graph.status_code, 200)
                self.assertGreater(len(graph.json()["nodes"]), 0)

                rj = client.get(f"/api/v1/investigations/{case_id}/reports/json", headers=hdr)
                self.assertEqual(rj.status_code, 200)
                rp = client.get(f"/api/v1/investigations/{case_id}/reports/pdf", headers=hdr)
                self.assertEqual(rp.status_code, 200)
                self.assertTrue(rp.content.startswith(b"%PDF-1.4"))

    def test_02_migration_003_idempotency_rollback_and_tx_rollback(self) -> None:
        db = Database(PG_URL, pool_min_size=1, pool_max_size=4)
        try:
            # 1. Repeat execution (idempotency): returns empty list of newly applied migrations
            db.init_schema()
            applied_again = db.init_schema()
            self.assertEqual(applied_again, [], f"Expected idempotent re-run, got {applied_again}")

            # 2. Transaction rollback leaves zero partial rows in osint_runs
            with self.assertRaises(RuntimeError):
                with db.connection() as conn:
                    conn.execute(
                        "INSERT INTO run_id_counters (year, last_seq) VALUES (2099, 1)"
                    )
                    raise RuntimeError("Simulated mid-transaction failure")
            with db.connection() as conn:
                cnt = conn.execute("SELECT COUNT(*) AS c FROM run_id_counters WHERE year = 2099").fetchone()["c"]
            self.assertEqual(int(cnt), 0)

            # 3. Manual rollback script drops ONLY P2 tables and removes 003 from schema_migrations
            rollback_sql = (
                BACKEND_DIR / "migrations" / "rollback" / "003_osint_intelligence_engine_down.sql"
            ).read_text(encoding="utf-8")
            with db.connection() as conn:
                conn.execute(rollback_sql)
                still_exists = conn.execute(
                    "SELECT COUNT(*) AS c FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_name = 'osint_runs'"
                ).fetchone()["c"]
                core_exists = conn.execute(
                    "SELECT COUNT(*) AS c FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_name = 'investigations'"
                ).fetchone()["c"]
            self.assertEqual(int(still_exists), 0)
            self.assertEqual(int(core_exists), 1)

            # 4. Re-applying migrations cleanly restores 003
            reapplied = db.init_schema()
            self.assertEqual(reapplied, ["003_osint_intelligence_engine.sql"])
            with db.connection() as conn:
                restored = conn.execute(
                    "SELECT COUNT(*) AS c FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_name = 'osint_runs'"
                ).fetchone()["c"]
            self.assertEqual(int(restored), 1)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
