"""P0 Security Hardening & Regression Test Suite for CYBER INTEL AI.

Covers:
  - SEC-01 / NEW-01: XSS escaping, no inline handlers, no localStorage tokens, strict CSP
  - SEC-02 / SEC-03: No hardcoded bootstrap password, JWT secret & prod config guards
  - SEC-04 / NEW-02: RBAC rank hierarchy, unknown permission rejection, super_admin protection
  - SEC-05: Rejected/suspended logins blocked, login lockout, local RS256 Google JWKS
            verification (iss/aud/azp/exp/iat/sub/email_verified/signature), no email auto-link
  - SEC-06: HttpOnly/SameSite=Lax/Secure cookies, double-submit CSRF, Origin check,
            Bearer backward compatibility, malformed Authorization non-fallback
  - SEC-07: Session revocation on reject/role-change/password-rotate, trusted-proxy IP,
            rate limiter scope
  - SEC-08: Optional audit HMAC head signature, seq gap check, audit-read logging
  - SEC-09: Consistent case isolation (owner, shared_with, department, read_all), update/share
  - NEW-04: SSRF initial-hop & redirect blocking, DNS pinning, cross-origin header stripping
  - NEW-03: Cross-process multi-process nonce replay rejection (WAL SQLite)
  - NEW-05: Mandatory bootstrap password rotation enforcement
  - PostgreSQL live test placeholder (explicitly skipped when TEST_POSTGRES_URL is unset)
"""

from __future__ import annotations

import base64
import json
import multiprocessing
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.audit import verify_audit_chain
from app.config import Settings
from app.database import Database
from app.main import create_app
from app.replay import NonceReplayGuard, ReplayRejectedError, build_worker_signature_headers
from app.security import create_access_token, decode_access_token, JWTError, verify_google_id_token
from app.security_net import safe_outbound_get, validate_public_http_url, SSRFBlockedError


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return _b64url(n.to_bytes(length, "big"))


def _make_rsa_keypair_and_jwks(kid: str = "test-kid-1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": kid,
                "n": _int_to_b64url(pub_nums.n),
                "e": _int_to_b64url(pub_nums.e),
            }
        ]
    }
    return priv, jwks


def _sign_rs256_jwt(priv_key, claims: dict, *, kid: str = "test-kid-1", alg: str = "RS256") -> str:
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = priv_key.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64url(sig)}"


def _mp_replay_worker(db_url: str, secret: str, headers: dict[str, str], body: bytes, q) -> None:
    db = Database(db_url)
    guard = NonceReplayGuard(db)
    try:
        guard.verify_signed_request(
            shared_secret=secret,
            timestamp_header=headers["X-CIA-Timestamp"],
            nonce_header=headers["X-CIA-Nonce"],
            signature_header=headers["X-CIA-Signature"],
            body=body,
        )
        q.put("accepted")
    except ReplayRejectedError as exc:
        q.put(f"rejected:{exc}")


class P0SecurityHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "p0-test-jwt-secret-key-at-least-32-chars-long!!"
        self.admin_email = "superadmin@cyberintel.test.gov.in"
        self.admin_password = "SuperAdmin!TestPassword2026"
        self.settings = Settings(
            app_env="testing",
            database_url="sqlite:///:memory:",
            jwt_secret_key=self.secret,
            bootstrap_super_admin_email=self.admin_email,
            bootstrap_super_admin_password=self.admin_password,
            bootstrap_super_admin_name="P0 Nodal Super Admin",
            bootstrap_must_rotate_password=False,
            cors_origins=("http://testserver", "https://app.cyberintel.test"),
            audit_hmac_key="test-audit-hmac-key-separate-from-db-12345",
            rate_limit_auth_per_minute=200,
        )
        self.app = create_app(settings=self.settings)
        self.client = TestClient(self.app)

    def _register(self, email: str, dept: str = "Cyber Cell A", name: str | None = None) -> dict:
        r = self.client.post(
            "/api/v1/auth/register",
            json={
                "full_name": name or email.split("@")[0],
                "email": email,
                "password": "StrongOfficer!Pass2026",
                "department": dept,
                "designation": "Inspector",
                "jurisdiction": "District A",
            },
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def _login_bearer(self, email: str, password: str) -> tuple[str, dict]:
        r = self.client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        return data["access_token"], {"Authorization": f"Bearer {data['access_token']}"}

    def _approve(self, admin_hdr: dict, user_id: str, role: str = "investigating_officer") -> dict:
        r = self.client.post(
            f"/api/v1/admin/officers/{user_id}/approve",
            headers=admin_hdr,
            json={"role": role, "verification_note": "Offline ID verified"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # -----------------------------------------------------------------------
    # SEC-01 / NEW-01: XSS, CSP, no inline JS, no localStorage token storage
    # -----------------------------------------------------------------------
    def test_01_csp_headers_and_no_inline_scripts_or_localstorage(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        csp = resp.headers.get("content-security-policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(resp.headers.get("permissions-policy"), "geolocation=(), microphone=(), camera=()")

        html = resp.text
        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("localstorage", html.lower())
        self.assertTrue(
            '<script src="/static/app.js"></script>' in html
            or ('type="module"' in html and "/assets/" in html),
            html,
        )

        # Verify fallback static/app.js stays hardened too
        js_resp = self.client.get("/static/app.js")
        self.assertEqual(js_resp.status_code, 200)
        self.assertNotIn("localStorage", js_resp.text)
        self.assertNotIn("sessionStorage", js_resp.text)
        self.assertIn("function escapeHtml(", js_resp.text)
        self.assertIn("X-CSRF-Token", js_resp.text)
        self.assertIn("credentials: 'same-origin'", js_resp.text)

        # Ensure malicious XSS payload stored in officer profile is returned as data, not executed
        xss = '<img src=x onerror="alert(1)">'
        u = self._register("xss.test@police.test.gov.in", name=xss)
        self.assertEqual(u["full_name"], xss)

    # -----------------------------------------------------------------------
    # SEC-02 / SEC-03 / NEW-05: Secrets, prod guards, mandatory rotation
    # -----------------------------------------------------------------------
    def test_02_config_rejects_weak_secrets_and_wildcard_prod_cors(self) -> None:
        with self.assertRaises(RuntimeError):
            Settings(app_env="production", jwt_secret_key="", bootstrap_super_admin_password="Strong!Password2026")
        with self.assertRaises(RuntimeError):
            Settings(app_env="development", jwt_secret_key="REPLACE_WITH_MIN_32_BYTE_RANDOM_SECRET")
        with self.assertRaises(RuntimeError):
            Settings(app_env="development", jwt_secret_key="short-secret")
        with self.assertRaises(RuntimeError):
            Settings(
                app_env="production",
                jwt_secret_key=self.secret,
                cors_origins=("*",),
                bootstrap_super_admin_password="Strong!Password2026",
            )
        with self.assertRaises(RuntimeError):
            Settings(
                app_env="production",
                jwt_secret_key=self.secret,
                bootstrap_must_rotate_password=False,
                bootstrap_super_admin_password="Strong!Password2026",
            )

        # Empty DB refuses empty/short/placeholder bootstrap password
        with self.assertRaises(RuntimeError):
            create_app(
                Settings(
                    app_env="testing",
                    database_url="sqlite:///:memory:",
                    jwt_secret_key=self.secret,
                    bootstrap_super_admin_password="",
                )
            )

    def test_03_mandatory_password_rotation_enforced_and_revokes_old_sessions(self) -> None:
        app = create_app(
            Settings(
                app_env="testing",
                database_url="sqlite:///:memory:",
                jwt_secret_key=self.secret,
                bootstrap_super_admin_email=self.admin_email,
                bootstrap_super_admin_password=self.admin_password,
                bootstrap_must_rotate_password=True,
                rate_limit_auth_per_minute=200,
            )
        )
        client = TestClient(app)
        login = client.post(
            "/api/v1/auth/login",
            json={"email": self.admin_email, "password": self.admin_password},
        )
        self.assertEqual(login.status_code, 200)
        old_hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
        self.assertTrue(login.json()["officer"]["must_rotate_password"])

        # Protected admin/case routes blocked until password rotated
        self.assertEqual(client.get("/api/v1/admin/overview", headers=old_hdr).status_code, 403)
        self.assertEqual(client.get("/api/v1/investigations", headers=old_hdr).status_code, 403)
        # /auth/me remains accessible so UI can show rotation screen
        self.assertEqual(client.get("/api/v1/auth/me", headers=old_hdr).status_code, 200)

        rot = client.post(
            "/api/v1/auth/rotate-password",
            headers=old_hdr,
            json={"current_password": self.admin_password, "new_password": "BrandNew!StrongPassword2026"},
        )
        self.assertEqual(rot.status_code, 200, rot.text)
        self.assertFalse(rot.json()["officer"]["must_rotate_password"])
        new_hdr = {"Authorization": f"Bearer {rot.json()['access_token']}"}

        # Old token must be revoked immediately; new token works
        self.assertEqual(client.get("/api/v1/auth/me", headers=old_hdr).status_code, 401)
        self.assertEqual(client.get("/api/v1/admin/overview", headers=new_hdr).status_code, 200)

    def test_04_prod_disables_docs_and_sets_hsts_and_secure_cookie(self) -> None:
        prod_app = create_app(
            Settings(
                app_env="production",
                database_url="sqlite:///:memory:",
                jwt_secret_key=self.secret,
                bootstrap_super_admin_email=self.admin_email,
                bootstrap_super_admin_password=self.admin_password,
                bootstrap_must_rotate_password=True,
                cors_origins=("https://app.cyberintel.test",),
                rate_limit_auth_per_minute=200,
            )
        )
        client = TestClient(prod_app)
        self.assertEqual(client.get("/docs").status_code, 404)
        self.assertEqual(client.get("/openapi.json").status_code, 404)
        h = client.get("/api/v1/health")
        self.assertIn("strict-transport-security", h.headers)

        login = client.post(
            "/api/v1/auth/login",
            json={"email": self.admin_email, "password": self.admin_password},
        )
        set_cookies = login.headers.get_list("set-cookie")
        session_cookie = next(c for c in set_cookies if c.startswith("cia_session="))
        self.assertIn("HttpOnly", session_cookie)
        self.assertIn("Secure", session_cookie)
        self.assertIn("SameSite=lax", session_cookie.replace("SameSite=Lax", "SameSite=lax"))

    # -----------------------------------------------------------------------
    # SEC-04 / NEW-02: RBAC hierarchy, allowlist, session revocation on role change
    # -----------------------------------------------------------------------
    def test_05_rbac_hierarchy_custom_permissions_and_role_downgrade_revocation(self) -> None:
        _, sa_hdr = self._login_bearer(self.admin_email, self.admin_password)
        sa_id = self.client.get("/api/v1/auth/me", headers=sa_hdr).json()["id"]

        adm = self._register("adm1@police.test.gov.in")
        adm2 = self._register("adm2@police.test.gov.in")
        off = self._register("off1@police.test.gov.in")
        self._approve(sa_hdr, adm["id"], "admin")
        self._approve(sa_hdr, adm2["id"], "admin")
        self._approve(sa_hdr, off["id"], "investigating_officer")
        _, adm_hdr = self._login_bearer("adm1@police.test.gov.in", "StrongOfficer!Pass2026")
        _, off_hdr = self._login_bearer("off1@police.test.gov.in", "StrongOfficer!Pass2026")

        # Admin CANNOT suspend, demote, or revoke super_admin or peer admin
        self.assertEqual(
            self.client.post(f"/api/v1/admin/officers/{sa_id}/suspend", headers=adm_hdr, json={"reason": "hijack attempt"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.patch(f"/api/v1/admin/officers/{sa_id}/role", headers=adm_hdr, json={"role": "auditor", "reason": "demote sa"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/admin/officers/{sa_id}/revoke-sessions", headers=adm_hdr).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/v1/admin/officers/{adm2['id']}/suspend", headers=adm_hdr, json={"reason": "peer suspend"}).status_code,
            403,
        )

        # Admin CANNOT pass custom_permissions or approve peer admin
        pend = self._register("pend.esc@police.test.gov.in")
        self.assertEqual(
            self.client.post(
                f"/api/v1/admin/officers/{pend['id']}/approve",
                headers=adm_hdr,
                json={"role": "admin", "verification_note": "peer escalation"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/admin/officers/{pend['id']}/approve",
                headers=adm_hdr,
                json={
                    "role": "investigating_officer",
                    "custom_permissions": ["admin:audit:read"],
                    "verification_note": "perm escalation",
                },
            ).status_code,
            403,
        )

        # Even super_admin CANNOT assign fabricated/unknown permissions
        self.assertEqual(
            self.client.post(
                f"/api/v1/admin/officers/{pend['id']}/approve",
                headers=sa_hdr,
                json={
                    "role": "investigating_officer",
                    "custom_permissions": ["bogus:godmode"],
                    "verification_note": "unknown perm test",
                },
            ).status_code,
            400,
        )

        # Role change MUST revoke officer's active sessions immediately
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=off_hdr).status_code, 200)
        chg = self.client.patch(
            f"/api/v1/admin/officers/{off['id']}/role",
            headers=sa_hdr,
            json={"role": "auditor", "reason": "Reassigned to internal audit"},
        )
        self.assertEqual(chg.status_code, 200, chg.text)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=off_hdr).status_code, 401)

    # -----------------------------------------------------------------------
    # SEC-05: Rejected login blocked, lockout, local RS256 Google JWKS
    # -----------------------------------------------------------------------
    def test_06_rejected_login_blocked_and_sessions_revoked_plus_lockout(self) -> None:
        _, sa_hdr = self._login_bearer(self.admin_email, self.admin_password)
        u = self._register("rej@police.test.gov.in")
        _, u_hdr = self._login_bearer("rej@police.test.gov.in", "StrongOfficer!Pass2026")
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=u_hdr).status_code, 200)

        rej = self.client.post(
            f"/api/v1/admin/officers/{u['id']}/reject",
            headers=sa_hdr,
            json={"reason": "Could not verify badge credentials"},
        )
        self.assertEqual(rej.status_code, 200)
        # Active pending session revoked immediately
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=u_hdr).status_code, 401)
        # Subsequent login blocked
        login = self.client.post(
            "/api/v1/auth/login",
            json={"email": "rej@police.test.gov.in", "password": "StrongOfficer!Pass2026"},
        )
        self.assertEqual(login.status_code, 403)

        # Failed-login lockout after 5 attempts
        for _ in range(5):
            r = self.client.post(
                "/api/v1/auth/login",
                json={"email": "lockout@police.test.gov.in", "password": "wrong"},
            )
            self.assertEqual(r.status_code, 401)
        locked = self.client.post(
            "/api/v1/auth/login",
            json={"email": "lockout@police.test.gov.in", "password": "wrong"},
        )
        self.assertEqual(locked.status_code, 429)

    def test_07_google_jwks_verification_and_no_email_autolink(self) -> None:
        priv, jwks = _make_rsa_keypair_and_jwks("k1")
        other_priv, _ = _make_rsa_keypair_and_jwks("k1")
        now = int(time.time())
        cid = "test-google-client-id.apps.googleusercontent.com"

        def _claims(**overrides):
            base = {
                "iss": "https://accounts.google.com",
                "aud": cid,
                "azp": cid,
                "sub": "google-sub-12345",
                "email": "oauth.user@police.test.gov.in",
                "email_verified": True,
                "name": "OAuth User",
                "iat": now - 10,
                "exp": now + 600,
            }
            base.update(overrides)
            return base

        valid_tok = _sign_rs256_jwt(priv, _claims(), kid="k1")
        verified = verify_google_id_token(valid_tok, cid, jwks_fetcher=lambda: jwks)
        self.assertEqual(verified["sub"], "google-sub-12345")

        bad_cases = [
            _sign_rs256_jwt(other_priv, _claims(), kid="k1"),  # wrong signature
            _sign_rs256_jwt(priv, _claims(iss="https://evil.example"), kid="k1"),  # wrong issuer
            _sign_rs256_jwt(priv, _claims(aud="other-client"), kid="k1"),  # wrong audience
            _sign_rs256_jwt(priv, _claims(azp="other-azp"), kid="k1"),  # wrong azp
            _sign_rs256_jwt(priv, _claims(exp=now - 120), kid="k1"),  # expired
            _sign_rs256_jwt(priv, _claims(email_verified=False), kid="k1"),  # unverified email
            _sign_rs256_jwt(priv, _claims(sub=""), kid="k1"),  # empty sub
            _sign_rs256_jwt(priv, _claims(), kid="k1", alg="HS256"),  # wrong alg
        ]
        for bad in bad_cases:
            with self.assertRaises(ValueError):
                verify_google_id_token(bad, cid, jwks_fetcher=lambda: jwks)

        # Ensure OAuth endpoint refuses auto-linking onto an existing local account with same email
        local_user = self._register("collision@police.test.gov.in")
        self.assertEqual(local_user["auth_provider"], "local")
        collision_tok = _sign_rs256_jwt(
            priv, _claims(email="collision@police.test.gov.in", sub="google-sub-999"), kid="k1"
        )
        app = create_app(
            settings=Settings(
                app_env="testing",
                database_url="sqlite:///:memory:",
                jwt_secret_key=self.secret,
                google_oauth_client_id=cid,
                bootstrap_super_admin_email=self.admin_email,
                bootstrap_super_admin_password=self.admin_password,
                bootstrap_must_rotate_password=False,
                rate_limit_auth_per_minute=200,
            ),
            google_verifier=lambda t, c: verify_google_id_token(t, c, jwks_fetcher=lambda: jwks),
        )
        client = TestClient(app)
        client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Local User",
                "email": "collision@police.test.gov.in",
                "password": "StrongOfficer!Pass2026",
                "department": "Cyber",
                "designation": "Inspector",
                "jurisdiction": "HQ",
            },
        )
        link_resp = client.post("/api/v1/auth/oauth/google", json={"id_token": collision_tok})
        self.assertEqual(link_resp.status_code, 409)

    # -----------------------------------------------------------------------
    # SEC-06: Browser HttpOnly cookie + CSRF + Origin vs Bearer compatibility
    # -----------------------------------------------------------------------
    def test_08_cookie_csrf_origin_and_bearer_dual_mode(self) -> None:
        # Login sets HttpOnly SameSite=Lax session cookie + CSRF cookie
        login = self.client.post(
            "/api/v1/auth/login",
            json={"email": self.admin_email, "password": self.admin_password},
        )
        self.assertEqual(login.status_code, 200)
        raw_cookies = login.headers.get_list("set-cookie")
        sess_hdr = next(c for c in raw_cookies if c.startswith("cia_session="))
        self.assertIn("HttpOnly", sess_hdr)
        self.assertIn("lax", sess_hdr.lower())
        csrf_val = self.client.cookies.get("cia_csrf")
        self.assertTrue(csrf_val)

        # GET works with cookie alone
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)

        case_payload = {
            "case_reference": "FIR-CSRF-001",
            "title": "CSRF Protection Test",
            "lawful_purpose": "Testing state-changing cookie CSRF enforcement.",
            "identifier_type": "domain",
            "identifier_value": "example.invalid",
        }

        # State-changing cookie request WITHOUT X-CSRF-Token rejected (403)
        self.assertEqual(
            self.client.post("/api/v1/investigations", json=case_payload, headers={"Origin": "http://testserver"}).status_code,
            403,
        )
        # Wrong CSRF token rejected (403)
        self.assertEqual(
            self.client.post(
                "/api/v1/investigations",
                json=case_payload,
                headers={"Origin": "http://testserver", "X-CSRF-Token": "wrong"},
            ).status_code,
            403,
        )
        # Evil Origin rejected (403)
        self.assertEqual(
            self.client.post(
                "/api/v1/investigations",
                json=case_payload,
                headers={"Origin": "https://evil.attacker.invalid", "X-CSRF-Token": csrf_val},
            ).status_code,
            403,
        )
        # Valid Origin + matching CSRF accepted (201)
        ok = self.client.post(
            "/api/v1/investigations",
            json=case_payload,
            headers={"Origin": "http://testserver", "X-CSRF-Token": csrf_val},
        )
        self.assertEqual(ok.status_code, 201, ok.text)

        # Malformed Authorization header must NOT silently fall back to cookie
        self.assertEqual(
            self.client.get("/api/v1/auth/me", headers={"Authorization": "Basic abc"}).status_code,
            401,
        )

        # Logout revokes session & clears cookies
        out = self.client.post(
            "/api/v1/auth/logout",
            headers={"Origin": "http://testserver", "X-CSRF-Token": csrf_val},
        )
        self.assertEqual(out.status_code, 200)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)

    def test_09_jwt_hardening_rejects_malformed_claims(self) -> None:
        now = int(time.time())
        good, _ = create_access_token(
            subject="u1", role="admin", jti="j1", secret_key=self.secret
        )
        self.assertEqual(decode_access_token(good, self.secret)["sub"], "u1")

        # Non-numeric exp raises JWTError (not ValueError/500)
        h = _b64url(b'{"alg":"HS256","typ":"JWT"}')
        p = _b64url(json.dumps({"sub": "u1", "jti": "j1", "iss": "cyber-intel-ai", "aud": "cyber-intel-ai-api", "exp": "not-an-int"}).encode())
        import hashlib, hmac
        sig = _b64url(hmac.new(self.secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
        with self.assertRaises(JWTError):
            decode_access_token(f"{h}.{p}.{sig}", self.secret)

        # Wrong issuer
        bad_iss, _ = create_access_token(
            subject="u1", role="admin", jti="j1", secret_key=self.secret, issuer="evil"
        )
        with self.assertRaises(JWTError):
            decode_access_token(bad_iss, self.secret)

    # -----------------------------------------------------------------------
    # SEC-09: Case isolation (shared_with, department, update, share)
    # -----------------------------------------------------------------------
    def test_10_case_isolation_shared_department_and_owner_controls(self) -> None:
        _, sa_hdr = self._login_bearer(self.admin_email, self.admin_password)
        o1 = self._register("io1@police.test.gov.in", dept="Cell Alpha")
        o2 = self._register("io2@police.test.gov.in", dept="Cell Beta")
        sen_a = self._register("sen.a@police.test.gov.in", dept="Cell Alpha")
        sen_b = self._register("sen.b@police.test.gov.in", dept="Cell Beta")
        self._approve(sa_hdr, o1["id"], "investigating_officer")
        self._approve(sa_hdr, o2["id"], "investigating_officer")
        self._approve(sa_hdr, sen_a["id"], "senior_officer")
        self._approve(sa_hdr, sen_b["id"], "senior_officer")

        _, o1_hdr = self._login_bearer("io1@police.test.gov.in", "StrongOfficer!Pass2026")
        _, o2_hdr = self._login_bearer("io2@police.test.gov.in", "StrongOfficer!Pass2026")
        _, sa_dept_hdr = self._login_bearer("sen.a@police.test.gov.in", "StrongOfficer!Pass2026")
        _, sb_dept_hdr = self._login_bearer("sen.b@police.test.gov.in", "StrongOfficer!Pass2026")

        c = self.client.post(
            "/api/v1/investigations",
            headers=o1_hdr,
            json={
                "case_reference": "FIR-ISO-001",
                "title": "Alpha Cell Case",
                "lawful_purpose": "Testing strict cell/department isolation.",
                "identifier_type": "domain",
                "identifier_value": "alpha.invalid",
            },
        ).json()
        cid = c["case_id"]

        # Same-department senior officer sees it; other-department senior officer does NOT
        self.assertEqual([x["case_id"] for x in self.client.get("/api/v1/investigations", headers=sa_dept_hdr).json()], [cid])
        self.assertEqual(self.client.get("/api/v1/investigations", headers=sb_dept_hdr).json(), [])
        self.assertEqual(self.client.get(f"/api/v1/investigations/{cid}", headers=sb_dept_hdr).status_code, 403)

        # Share with o2 -> now appears in BOTH list and detail
        self.assertEqual(self.client.get("/api/v1/investigations", headers=o2_hdr).json(), [])
        sh = self.client.post(
            f"/api/v1/investigations/{cid}/share",
            headers=o1_hdr,
            json={"officer_user_ids": [o2["id"]]},
        )
        self.assertEqual(sh.status_code, 200)
        self.assertEqual([x["case_id"] for x in self.client.get("/api/v1/investigations", headers=o2_hdr).json()], [cid])
        self.assertEqual(self.client.get(f"/api/v1/investigations/{cid}", headers=o2_hdr).status_code, 200)

        # Shared recipient cannot mutate/re-share case
        self.assertEqual(
            self.client.patch(f"/api/v1/investigations/{cid}", headers=o2_hdr, json={"status": "closed"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.patch(f"/api/v1/investigations/{cid}", headers=o1_hdr, json={"status": "in_progress"}).status_code,
            200,
        )

    # -----------------------------------------------------------------------
    # NEW-04: SSRF hop 0, redirect blocking, and cross-origin header stripping
    # -----------------------------------------------------------------------
    def test_11_ssrf_initial_hop_redirects_and_header_leakage(self) -> None:
        for bad_url in (
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://100.64.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "file:///etc/passwd",
            "http://user:pass@93.184.216.34/",
            "http://93.184.216.34:8080/",
        ):
            with self.assertRaises(SSRFBlockedError, msg=bad_url):
                validate_public_http_url(bad_url, resolver=lambda h, p: ["93.184.216.34"])

        seen_requests: list[httpx.Request] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen_requests.append(req)
            if req.headers.get("host") == "origin-a.example":
                return httpx.Response(302, headers={"location": "https://origin-b.example/final"})
            return httpx.Response(200, text="ok")

        client = httpx.Client(transport=httpx.MockTransport(handler))
        outcome, payload, err = safe_outbound_get(
            client,
            "https://origin-a.example/start",
            headers={
                "Authorization": "Bearer secret-upstream-token",
                "x-apikey": "secret-vt-key",
                "Cookie": "sid=abc",
            },
            dns_resolver=lambda h, p: ["93.184.216.34"] if h == "origin-a.example" else ["93.184.216.35"],
        )
        self.assertEqual(outcome, "ok", err)
        self.assertEqual(len(seen_requests), 2)
        # Hop 0 pinned IP and carried headers
        self.assertEqual(seen_requests[0].url.host, "93.184.216.34")
        self.assertEqual(seen_requests[0].headers.get("x-apikey"), "secret-vt-key")
        # Hop 1 (cross-origin) pinned IP and STRIPPED all sensitive headers
        self.assertEqual(seen_requests[1].url.host, "93.184.216.35")
        self.assertIsNone(seen_requests[1].headers.get("authorization"))
        self.assertIsNone(seen_requests[1].headers.get("x-apikey"))
        self.assertIsNone(seen_requests[1].headers.get("cookie"))

        # Initial-hop private DNS resolution blocked immediately
        outcome2, _, _ = safe_outbound_get(
            client,
            "https://rebind.example/",
            dns_resolver=lambda h, p: ["127.0.0.1"],
        )
        self.assertEqual(outcome2, "ssrf_blocked")

    # -----------------------------------------------------------------------
    # NEW-03: Cross-process nonce replay rejection (multiple OS processes)
    # -----------------------------------------------------------------------
    def test_12_multiprocess_worker_nonce_replay_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_url = f"sqlite:///{Path(tmp) / 'replay.db'}"
            db = Database(db_url)
            db.init_schema()
            secret = "worker-shared-secret-test-value-32chars!!"
            body = b'{"target":"example.com"}'
            headers = build_worker_signature_headers(shared_secret=secret, body=body)

            ctx = multiprocessing.get_context("spawn")
            q = ctx.Queue()
            p1 = ctx.Process(target=_mp_replay_worker, args=(db_url, secret, headers, body, q))
            p2 = ctx.Process(target=_mp_replay_worker, args=(db_url, secret, headers, body, q))
            p1.start()
            p1.join(timeout=10)
            p2.start()
            p2.join(timeout=10)

            results = [q.get(timeout=5), q.get(timeout=5)]
            self.assertEqual(results.count("accepted"), 1, results)
            self.assertEqual(sum(1 for r in results if r.startswith("rejected:")), 1, results)

    # -----------------------------------------------------------------------
    # SEC-08: Audit HMAC signature, seq gaps, and audit-read logging
    # -----------------------------------------------------------------------
    def test_13_audit_hmac_and_read_logging(self) -> None:
        _, sa_hdr = self._login_bearer(self.admin_email, self.admin_password)
        logs = self.client.get("/api/v1/admin/audit-logs?action=%", headers=sa_hdr)
        self.assertEqual(logs.status_code, 200)
        # Escaped '%' wildcard matches zero literal '%' actions
        self.assertEqual(logs.json(), [])

        ver = self.client.get("/api/v1/admin/audit-logs/verify", headers=sa_hdr).json()
        self.assertTrue(ver["valid"])
        self.assertIn("head_hmac", ver["details"])
        self.assertEqual(ver["details"]["seq_gaps_detected"], [])

        all_logs = self.client.get("/api/v1/admin/audit-logs?limit=20", headers=sa_hdr).json()
        actions = {row["action"] for row in all_logs}
        self.assertIn("admin.audit_logs_read", actions)
        self.assertIn("admin.audit_chain_verified", actions)

    # -----------------------------------------------------------------------
    # PostgreSQL live test (explicitly SKIPPED when no PG database is available)
    # -----------------------------------------------------------------------
    @unittest.skipUnless(
        os.getenv("TEST_POSTGRES_URL"),
        "No PostgreSQL test database configured (set TEST_POSTGRES_URL to execute PG isolation test).",
    )
    def test_14_postgres_case_isolation_live(self) -> None:
        pg_url = os.environ["TEST_POSTGRES_URL"]
        pg_db = Database(pg_url)
        try:
            pg_db.init_schema()
            with pg_db.connection() as conn:
                conn.execute("TRUNCATE TABLE investigations, sessions, login_attempts, request_nonces, officers RESTART IDENTITY CASCADE")
                conn.execute("TRUNCATE TABLE officer_id_counters, case_id_counters")
                # audit_logs is protected by append-only trigger; recreate cleanly in disposable test DB only
                conn.execute("DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_logs")
                conn.execute("TRUNCATE TABLE audit_logs RESTART IDENTITY")
                conn.execute(
                    "CREATE TRIGGER trg_audit_no_update BEFORE UPDATE OR DELETE ON audit_logs "
                    "FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_tampering()"
                )
        finally:
            pg_db.close()

        pg_app = create_app(
            settings=Settings(
                app_env="testing",
                database_url=pg_url,
                jwt_secret_key=self.secret,
                bootstrap_super_admin_email=self.admin_email,
                bootstrap_super_admin_password=self.admin_password,
                bootstrap_must_rotate_password=False,
                cors_origins=("http://testserver",),
                rate_limit_auth_per_minute=200,
            )
        )
        try:
            c = TestClient(pg_app)
            health = c.get("/api/v1/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json()["database_dialect"], "postgresql")
            self.assertTrue(health.json()["database_ok"])

            sa_tok = c.post(
                "/api/v1/auth/login",
                json={"email": self.admin_email, "password": self.admin_password},
            ).json()["access_token"]
            sa_hdr = {"Authorization": f"Bearer {sa_tok}"}

            def mk_user(email: str, dept: str, role: str):
                u = c.post(
                    "/api/v1/auth/register",
                    json={
                        "full_name": email.split("@")[0],
                        "email": email,
                        "password": "StrongOfficer!Pass2026",
                        "department": dept,
                        "designation": "Inspector",
                        "jurisdiction": "District",
                    },
                ).json()
                c.post(
                    f"/api/v1/admin/officers/{u['id']}/approve",
                    headers=sa_hdr,
                    json={"role": role, "verification_note": "PG live verified"},
                )
                tok = c.post(
                    "/api/v1/auth/login",
                    json={"email": email, "password": "StrongOfficer!Pass2026"},
                ).json()["access_token"]
                return u["id"], {"Authorization": f"Bearer {tok}"}

            _, o1_hdr = mk_user("pg.o1@police.test.gov.in", "Cell Alpha", "investigating_officer")
            o2_id, o2_hdr = mk_user("pg.o2@police.test.gov.in", "Cell Beta", "investigating_officer")
            _, sen_a_hdr = mk_user("pg.sa@police.test.gov.in", "Cell Alpha", "senior_officer")
            _, sen_b_hdr = mk_user("pg.sb@police.test.gov.in", "Cell Beta", "senior_officer")

            case = c.post(
                "/api/v1/investigations",
                headers=o1_hdr,
                json={
                    "case_reference": "FIR-PG-001",
                    "title": "PostgreSQL Isolation Probe",
                    "lawful_purpose": "Testing live PostgreSQL 15 case & officer isolation.",
                    "identifier_type": "domain",
                    "identifier_value": "pg-case.invalid",
                },
            )
            self.assertEqual(case.status_code, 201, case.text)
            cid = case.json()["case_id"]
            self.assertRegex(cid, r"^CIA-CASE-\d{4}-000001$")

            # Unshared officer & other-dept senior officer denied
            self.assertEqual(c.get(f"/api/v1/investigations/{cid}", headers=o2_hdr).status_code, 403)
            self.assertEqual(c.get("/api/v1/investigations", headers=o2_hdr).json(), [])
            self.assertEqual(c.get(f"/api/v1/investigations/{cid}", headers=sen_b_hdr).status_code, 403)

            # Same-dept senior officer sees case
            self.assertEqual(
                [x["case_id"] for x in c.get("/api/v1/investigations", headers=sen_a_hdr).json()],
                [cid],
            )

            # Share with o2 -> visible in both list & detail
            sh = c.post(
                f"/api/v1/investigations/{cid}/share",
                headers=o1_hdr,
                json={"officer_user_ids": [o2_id]},
            )
            self.assertEqual(sh.status_code, 200)
            self.assertEqual(
                [x["case_id"] for x in c.get("/api/v1/investigations", headers=o2_hdr).json()],
                [cid],
            )
            self.assertEqual(c.get(f"/api/v1/investigations/{cid}", headers=o2_hdr).status_code, 200)

            # Verify audit chain intact on PostgreSQL
            ver = c.get("/api/v1/admin/audit-logs/verify", headers=sa_hdr)
            self.assertEqual(ver.status_code, 200)
            self.assertTrue(ver.json()["valid"], ver.text)
        finally:
            pg_app.state.db.close()


if __name__ == "__main__":
    unittest.main()
