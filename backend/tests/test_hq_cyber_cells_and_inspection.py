"""Multi-Cell RBAC, HQ Administration, Case-Free OSINT Search Tracking & Controlled Inspection Tests.

Covers:
  1. Multiple Cyber Cells & multiple officers per cell
  2. Case-free Officer OSINT Search (`POST /api/v1/osint/search`) with automatic
     CIA-OSINT-YYYY-NNNNNN Search ID, server-side Officer ID & Cyber Cell ID, masked target
  3. Cell Admin strict cell isolation & cross-cell IDOR denial
  4. HQ Admin independent administration without unrestricted access to Cell data
  5. HQ Inspection Request workflow: request -> approve -> scoped view & export
  6. Rejection, immediate revocation, automatic expiry, and anti-self-approval
  7. Approved scope enforcement (search_ids, officer_history, findings)
  8. Append-only SHA-256 audit chain integrity & concurrent multi-cell activity (SQLite + PostgreSQL 15)
"""

from __future__ import annotations

import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings
from app.main import create_app


def _make_mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "rdap.org/domain/" in url:
            return httpx.Response(200, json={"ldhName": "synthetic-cell.example", "nameservers": [{"ldhName": "ns1.synthetic.example"}]})
        if "dns.google/resolve" in url:
            return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "93.184.216.34"}]})
        if "crt.sh" in url:
            return httpx.Response(200, json=[])
        if "ipwho.is/" in url:
            return httpx.Response(200, json={"success": True, "ip": "93.184.216.34", "country": "India", "country_code": "IN", "connection": {"asn": 64512, "isp": "Synthetic ISP"}})
        if "rdap.org/ip/" in url:
            return httpx.Response(200, json={"handle": "NET-1", "name": "SYN-NET", "startAddress": "93.184.216.0", "endAddress": "93.184.216.255", "country": "IN"})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


class MultiCellGovernanceTests(unittest.TestCase):
    def _build_app(self, database_url: str = "sqlite:///:memory:") -> tuple[TestClient, Settings, object]:
        settings = Settings(
            app_env="testing",
            database_url=database_url,
            jwt_secret_key="test-multicell-governance-secret-key-at-least-32-bytes-8888",
            bootstrap_super_admin_email="superadmin@cyberintel.test.gov.in",
            bootstrap_super_admin_password="SuperAdmin!MultiCell2026",
            bootstrap_super_admin_name="Nodal Super Admin",
            rate_limit_auth_per_minute=500,
            osint_rate_limit_per_minute=100,
            osint_burst_alert_threshold=50,
        )
        transport = _make_mock_transport()
        app = create_app(
            settings=settings,
            osint_http_client_factory=lambda: httpx.Client(transport=transport),
        )
        return TestClient(app), settings, app

    def _login(self, client: TestClient, email: str, password: str) -> dict[str, str]:
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def _register_and_approve(
        self, client: TestClient, admin_hdr: dict[str, str], email: str, role: str
    ) -> tuple[str, str, dict[str, str]]:
        u = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": f"Officer {email.split('@')[0]}",
                "email": email,
                "password": "StrongOfficer!Pass2026",
                "department": "Cyber Unit",
                "designation": role,
                "jurisdiction": "Test State",
            },
        ).json()
        app_r = client.post(
            f"/api/v1/admin/officers/{u['id']}/approve",
            headers=admin_hdr,
            json={"role": role, "verification_note": f"Verified {email}"},
        )
        self.assertEqual(app_r.status_code, 200, app_r.text)
        officer_id = app_r.json()["officer_id"]
        hdr = self._login(client, email, "StrongOfficer!Pass2026")
        return u["id"], officer_id, hdr

    def _setup_two_cells(self, client: TestClient, cfg: Settings) -> dict:
        sa_hdr = self._login(client, cfg.bootstrap_super_admin_email, cfg.bootstrap_super_admin_password)
        hq_uid, hq_oid, hq_hdr = self._register_and_approve(client, sa_hdr, "hq.admin@cyberintel.gov.in", "hq_admin")

        # HQ Admin creates two Cyber Cells independently (no approval required for HQ functions)
        c1 = client.post(
            "/api/v1/hq/cells",
            headers=hq_hdr,
            json={"cell_id": "CELL-NORTH-01", "cell_name": "North Cyber Cell", "jurisdiction": "North District"},
        )
        self.assertEqual(c1.status_code, 201, c1.text)
        c2 = client.post(
            "/api/v1/hq/cells",
            headers=hq_hdr,
            json={"cell_id": "CELL-SOUTH-02", "cell_name": "South Cyber Cell", "jurisdiction": "South District"},
        )
        self.assertEqual(c2.status_code, 201, c2.text)

        # Register Cell Admins + 2 officers per cell
        ca1_uid, ca1_oid, _ = self._register_and_approve(client, hq_hdr, "incharge.north@cyberintel.gov.in", "investigating_officer")
        ca2_uid, ca2_oid, _ = self._register_and_approve(client, hq_hdr, "incharge.south@cyberintel.gov.in", "investigating_officer")
        o1a_uid, o1a_oid, o1a_hdr = self._register_and_approve(client, hq_hdr, "io1.north@cyberintel.gov.in", "investigating_officer")
        o1b_uid, o1b_oid, o1b_hdr = self._register_and_approve(client, hq_hdr, "io2.north@cyberintel.gov.in", "investigating_officer")
        o2a_uid, o2a_oid, o2a_hdr = self._register_and_approve(client, hq_hdr, "io1.south@cyberintel.gov.in", "investigating_officer")

        # Assign Cell Admins & officers via HQ Admin
        self.assertEqual(
            client.post(f"/api/v1/hq/officers/{ca1_uid}/assign-cell", headers=hq_hdr, json={"cyber_cell_id": "CELL-NORTH-01", "make_cell_admin": True}).status_code,
            200,
        )
        self.assertEqual(
            client.post(f"/api/v1/hq/officers/{ca2_uid}/assign-cell", headers=hq_hdr, json={"cyber_cell_id": "CELL-SOUTH-02", "make_cell_admin": True}).status_code,
            200,
        )
        for uid, cid in [(o1a_uid, "CELL-NORTH-01"), (o1b_uid, "CELL-NORTH-01"), (o2a_uid, "CELL-SOUTH-02")]:
            self.assertEqual(
                client.post(f"/api/v1/hq/officers/{uid}/assign-cell", headers=hq_hdr, json={"cyber_cell_id": cid}).status_code,
                200,
            )

        # Re-login Cell Admins after role promotion so profile reflects cell_admin
        ca1_hdr = self._login(client, "incharge.north@cyberintel.gov.in", "StrongOfficer!Pass2026")
        ca2_hdr = self._login(client, "incharge.south@cyberintel.gov.in", "StrongOfficer!Pass2026")
        return {
            "sa_hdr": sa_hdr,
            "hq_uid": hq_uid, "hq_oid": hq_oid, "hq_hdr": hq_hdr,
            "ca1_uid": ca1_uid, "ca1_oid": ca1_oid, "ca1_hdr": ca1_hdr,
            "ca2_uid": ca2_uid, "ca2_oid": ca2_oid, "ca2_hdr": ca2_hdr,
            "o1a_oid": o1a_oid, "o1a_hdr": o1a_hdr,
            "o1b_oid": o1b_oid, "o1b_hdr": o1b_hdr,
            "o2a_oid": o2a_oid, "o2a_hdr": o2a_hdr,
        }

    def test_01_case_free_search_cell_isolation_and_hq_separation(self) -> None:
        client, cfg, _ = self._build_app()
        env = self._setup_two_cells(client, cfg)

        # Officers run direct OSINT searches WITHOUT Case ID
        s1 = client.post("/api/v1/osint/search", headers=env["o1a_hdr"], json={"module": "domain", "identifier_value": "synthetic-cell.example"})
        self.assertEqual(s1.status_code, 200, s1.text)
        b1 = s1.json()
        self.assertTrue(b1["search_id"].startswith("CIA-OSINT-"))
        self.assertEqual(b1["officer_id"], env["o1a_oid"])
        self.assertEqual(b1["cyber_cell_id"], "CELL-NORTH-01")
        self.assertNotEqual(b1["masked_target"], "synthetic-cell.example")

        s2 = client.post("/api/v1/osint/search", headers=env["o1b_hdr"], json={"module": "ip", "identifier_value": "93.184.216.34"})
        self.assertEqual(s2.status_code, 200)
        self.assertEqual(s2.json()["masked_target"], "93.184.*.*")

        s3 = client.post("/api/v1/osint/search", headers=env["o2a_hdr"], json={"module": "phone", "identifier_value": "+919800000001"})
        self.assertEqual(s3.status_code, 200)
        self.assertEqual(s3.json()["cyber_cell_id"], "CELL-SOUTH-02")
        self.assertEqual(s3.json()["masked_target"], "+91******0001")

        # Cell North Admin sees ONLY Cell North officers & searches (zero Cell South data)
        north_searches = client.get("/api/v1/cell/searches", headers=env["ca1_hdr"]).json()
        self.assertEqual(len(north_searches), 2)
        self.assertTrue(all(x["cyber_cell_id"] == "CELL-NORTH-01" for x in north_searches))

        south_searches = client.get("/api/v1/cell/searches", headers=env["ca2_hdr"]).json()
        self.assertEqual(len(south_searches), 1)
        self.assertEqual(south_searches[0]["cyber_cell_id"], "CELL-SOUTH-02")

        # HQ Admin CANNOT directly read Cell searches without inspection approval
        self.assertEqual(client.get("/api/v1/cell/searches", headers=env["hq_hdr"]).status_code, 403)
        # Regular officer CANNOT access Cell Admin or HQ Admin endpoints
        self.assertEqual(client.get("/api/v1/cell/searches", headers=env["o1a_hdr"]).status_code, 403)
        self.assertEqual(client.get("/api/v1/hq/cells", headers=env["o1a_hdr"]).status_code, 403)

    def test_02_hq_inspection_approval_scope_export_rejection_revocation_and_expiry(self) -> None:
        client, cfg, app = self._build_app()
        env = self._setup_two_cells(client, cfg)

        # Two searches in CELL-NORTH-01 by different officers
        s1_id = client.post("/api/v1/osint/search", headers=env["o1a_hdr"], json={"module": "domain", "identifier_value": "synthetic-cell.example"}).json()["search_id"]
        s2_id = client.post("/api/v1/osint/search", headers=env["o1b_hdr"], json={"module": "ip", "identifier_value": "93.184.216.34"}).json()["search_id"]

        # 1. HQ Admin requests access ONLY to s1_id in CELL-NORTH-01
        req = client.post(
            "/api/v1/hq/inspection-requests",
            headers=env["hq_hdr"],
            json={
                "target_cell_id": "CELL-NORTH-01",
                "purpose_category": "compliance_review",
                "reason": "Quarterly compliance review of selected domain search.",
                "scope_type": "search_ids",
                "search_ids": [s1_id],
                "requested_duration_hours": 12,
            },
        )
        self.assertEqual(req.status_code, 201, req.text)
        req_id = req.json()["request_id"]

        # Before approval -> HQ Admin gets 403
        self.assertEqual(client.get(f"/api/v1/hq/inspection-requests/{req_id}/records", headers=env["hq_hdr"]).status_code, 403)

        # Cross-cell IDOR: Cell South Admin CANNOT approve Cell North's request -> 403
        cross = client.post(
            f"/api/v1/cell/inspection-requests/{req_id}/approve",
            headers=env["ca2_hdr"],
            json={"decision_note": "Unauthorized cross-cell approval attempt"},
        )
        self.assertEqual(cross.status_code, 403)

        # Cell North Admin approves the request
        appr = client.post(
            f"/api/v1/cell/inspection-requests/{req_id}/approve",
            headers=env["ca1_hdr"],
            json={"decision_note": "Approved strictly for requested Search ID"},
        )
        self.assertEqual(appr.status_code, 200, appr.text)
        self.assertEqual(appr.json()["status"], "approved")

        # HQ Admin views approved records -> receives ONLY s1_id, NEVER s2_id
        view = client.get(f"/api/v1/hq/inspection-requests/{req_id}/records", headers=env["hq_hdr"])
        self.assertEqual(view.status_code, 200, view.text)
        returned_ids = [r["search_id"] for r in view.json()["records"]]
        self.assertEqual(returned_ids, [s1_id])
        self.assertNotIn(s2_id, returned_ids)

        # HQ Admin exports approved bundle (SHA-256 logged)
        exp = client.post(f"/api/v1/hq/inspection-requests/{req_id}/export", headers=env["hq_hdr"])
        self.assertEqual(exp.status_code, 200, exp.text)
        self.assertEqual(len(exp.json()["sha256_hash"]), 64)

        # Cell North Admin sees both view and export in Cell Access History
        hist = client.get("/api/v1/cell/access-history", headers=env["ca1_hdr"]).json()
        self.assertEqual({h["action"] for h in hist}, {"records_viewed", "records_exported"})

        # 2. Immediate Revocation blocks subsequent HQ access
        rev = client.post(
            f"/api/v1/cell/inspection-requests/{req_id}/revoke",
            headers=env["ca1_hdr"],
            json={"reason": "Inspection completed; revoking early"},
        )
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(rev.json()["status"], "revoked")
        self.assertEqual(client.get(f"/api/v1/hq/inspection-requests/{req_id}/records", headers=env["hq_hdr"]).status_code, 403)

        # 3. Rejection workflow blocks HQ access
        req_rej = client.post(
            "/api/v1/hq/inspection-requests",
            headers=env["hq_hdr"],
            json={
                "target_cell_id": "CELL-NORTH-01",
                "purpose_category": "internal_audit",
                "reason": "Broad unnarrowed review request for rejection test.",
                "scope_type": "officer_history",
                "officer_ids": [env["o1b_oid"]],
                "requested_duration_hours": 24,
            },
        ).json()["request_id"]
        rej = client.post(
            f"/api/v1/cell/inspection-requests/{req_rej}/reject",
            headers=env["ca1_hdr"],
            json={"decision_note": "Please specify narrower Search IDs"},
        )
        self.assertEqual(rej.status_code, 200)
        self.assertEqual(rej.json()["status"], "rejected")
        self.assertEqual(client.get(f"/api/v1/hq/inspection-requests/{req_rej}/records", headers=env["hq_hdr"]).status_code, 403)

        # 4. Automatic Expiry blocks HQ access and transitions status to 'expired'
        req_exp = client.post(
            "/api/v1/hq/inspection-requests",
            headers=env["hq_hdr"],
            json={
                "target_cell_id": "CELL-NORTH-01",
                "purpose_category": "work_verification",
                "reason": "Testing automatic expiry enforcement after approved duration.",
                "scope_type": "findings",
                "search_ids": [s2_id],
                "requested_duration_hours": 1,
            },
        ).json()["request_id"]
        client.post(
            f"/api/v1/cell/inspection-requests/{req_exp}/approve",
            headers=env["ca1_hdr"],
            json={"decision_note": "Approved for expiry test"},
        )
        # Simulate elapsed time by setting access_expires_at to 5 minutes ago
        past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0).isoformat()
        with app.state.db.connection() as conn:
            conn.execute("UPDATE hq_inspection_requests SET access_expires_at = ? WHERE request_id = ?", (past_iso, req_exp))
        exp_view = client.get(f"/api/v1/hq/inspection-requests/{req_exp}/records", headers=env["hq_hdr"])
        self.assertEqual(exp_view.status_code, 403)
        self.assertIn("expired", exp_view.json()["detail"].lower())

        # Audit chain remains 100% intact across all governance events
        verify = client.get("/api/v1/admin/audit-logs/verify", headers=env["sa_hdr"]).json()
        self.assertTrue(verify["valid"], verify)

    def test_03_anti_self_approval_and_ui_hooks(self) -> None:
        client, cfg, app = self._build_app()
        env = self._setup_two_cells(client, cfg)

        # Simulate a hybrid/misconfigured user who somehow created a request targeting their own cell
        req_id = client.post(
            "/api/v1/hq/inspection-requests",
            headers=env["hq_hdr"],
            json={
                "target_cell_id": "CELL-NORTH-01",
                "purpose_category": "administrative_inspection",
                "reason": "Testing anti-self-approval safeguard.",
                "scope_type": "officer_history",
                "officer_ids": [env["o1a_oid"]],
                "requested_duration_hours": 4,
            },
        ).json()["request_id"]
        with app.state.db.connection() as conn:
            conn.execute(
                "UPDATE hq_inspection_requests SET hq_requester_user_id = ? WHERE request_id = ?",
                (env["ca1_uid"], req_id),
            )
        self_appr = client.post(
            f"/api/v1/cell/inspection-requests/{req_id}/approve",
            headers=env["ca1_hdr"],
            json={"decision_note": "Attempting self-approval"},
        )
        self.assertEqual(self_appr.status_code, 403)
        self.assertIn("self-approval", self_appr.json()["detail"].lower())

        # Verify UI contains HQ Admin, Cell Admin, and Direct Search hooks
        ui = client.get("/")
        self.assertEqual(ui.status_code, 200)
        for hook in ("/hq/cells", "/hq/inspection-requests", "/cell/searches", "/cell/inspection-requests", "/osint/search"):
            self.assertIn(hook, ui.text)


class LivePostgresMultiCellTests(unittest.TestCase):
    def test_pg_multicell_concurrent_searches_and_inspection_audit(self) -> None:
        pg_url = os.environ.get("TEST_POSTGRES_MULTICELL_URL", "").strip()
        if not pg_url:
            self.skipTest("Set TEST_POSTGRES_MULTICELL_URL to run live PostgreSQL 15 multi-cell tests.")

        helper = MultiCellGovernanceTests()
        client, cfg, _ = helper._build_app(database_url=pg_url)
        env = helper._setup_two_cells(client, cfg)

        # Concurrent direct OSINT searches across two cells on PostgreSQL 15
        def run_search(hdr: dict[str, str], idx: int) -> tuple[int, str]:
            r = client.post(
                "/api/v1/osint/search",
                headers=hdr,
                json={"module": "domain", "identifier_value": f"sub{idx}.synthetic-cell.example"},
            )
            return r.status_code, (r.json().get("search_id", "") if r.status_code == 200 else "")

        tasks = [
            (env["o1a_hdr"], 1),
            (env["o1b_hdr"], 2),
            (env["o2a_hdr"], 3),
            (env["o1a_hdr"], 4),
        ]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda t: run_search(t[0], t[1]), tasks))

        self.assertTrue(all(code == 200 for code, _ in results), results)
        search_ids = [sid for _, sid in results]
        self.assertEqual(len(set(search_ids)), 4, "All concurrent CIA-OSINT Search IDs must be unique")

        # Verify Cell North sees 3 searches, Cell South sees 1 search
        self.assertEqual(len(client.get("/api/v1/cell/searches", headers=env["ca1_hdr"]).json()), 3)
        self.assertEqual(len(client.get("/api/v1/cell/searches", headers=env["ca2_hdr"]).json()), 1)

        # Verify full SHA-256 audit chain integrity on PostgreSQL 15
        audit = client.get("/api/v1/admin/audit-logs/verify", headers=env["sa_hdr"]).json()
        self.assertTrue(audit["valid"], audit)


if __name__ == "__main__":
    unittest.main()
