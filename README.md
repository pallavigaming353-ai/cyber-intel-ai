# CYBER INTEL AI

> **"One Platform. Multiple Intelligence Sources. Smarter Investigations."**

An authorised law-enforcement OSINT orchestration and digital intelligence investigation platform with permanent Officer ID issuance (`CIA-OFF-YYYY-NNNNNN`), strict Admin-gated onboarding, Role-Based Access Control (RBAC), case-level isolation, and SHA-256 hash-chained tamper-evident audit logging.

---

## Security & Architecture Highlights (Phase 1 — P0 Hardened)

- **Authentication & Pending-Gated Onboarding**
  - Official email/password registration (`scrypt` salted hashing) and **local RS256 JWKS** Google OAuth 2.0 ID-token verification (`iss`, `aud`, `azp`, `exp`, `iat`, `sub`, `email_verified`).
  - Automatic email-based linking onto existing `local` accounts is **disabled** (`409 Conflict`).
  - **Zero auto-access:** New Email and Google sign-ups enter `pending` status with `officer_id = NULL` and zero intelligence permissions until an Admin verifies credentials offline and approves the account.
  - Both `suspended` and `rejected` accounts are blocked from signing in and have active sessions revoked immediately.
- **Dual-Mode Session Security (Browser Cookies + Bearer API Clients)**
  - **Browser:** `HttpOnly`, `SameSite=Lax` (`Secure` outside dev/testing) session cookie (`cia_session`) paired with double-submit CSRF cookie (`cia_csrf`) and required `X-CSRF-Token` header + strict `Origin`/`Referer` validation on state-changing requests. No tokens are stored in `localStorage`.
  - **CLI & Automated Clients:** `Authorization: Bearer <token>` continues to work without browser cookies or CSRF headers.
  - **Migration note:** Existing browser integrations reading `access_token` from JSON should switch to `credentials: 'same-origin'` + `X-CSRF-Token`.
- **Mandatory Bootstrap Password Rotation & Secret Guards**
  - No hardcoded default Super Admin password; empty-database bootstrap requires a `>= 12` char non-placeholder `BOOTSTRAP_SUPER_ADMIN_PASSWORD` and enforces `must_rotate_password = true` until `POST /api/v1/auth/rotate-password` succeeds.
  - `JWT_SECRET_KEY` (>= 32 chars, non-placeholder) is mandatory outside `development`/`testing`.
- **Role-Based Access Control (RBAC) & Case Isolation**
  - Five roles with strict numeric hierarchy (`super_admin` > `admin` > `senior_officer` > `investigating_officer` > `auditor`) preventing peer/upward modification, suspension, or revocation.
  - Custom permissions validated against `ALL_PERMISSIONS` allowlist and restricted to `super_admin`.
  - Consistent case isolation across list and detail endpoints (owner, `shared_with`, department for `senior_officer`, or `investigations:read_all`), plus owner-gated update and share endpoints.
- **SSRF Guard, Distributed Replay Protection & Strict CSP**
  - `backend/app/security_net.py` pins DNS IPs on **initial hop and redirects**, blocks private/loopback/link-local/CGNAT/metadata IPs, and strips sensitive headers on cross-origin redirects.
  - `backend/app/replay.py` enforces atomic DB-backed HMAC nonce replay rejection safe across multiple OS processes/workers.
  - Strict CSP (`script-src 'self'`), HSTS (non-dev/HTTPS), `Permissions-Policy`, and escaped DOM rendering in `static/app.js`.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/phase_0_2_pr_comparative_audit.md`](docs/phase_0_2_pr_comparative_audit.md) for the full architecture and comparative PR audit.

---

## Quick Start (Local Development)

```bash
# 1. Copy environment template and set a real JWT_SECRET_KEY and BOOTSTRAP_SUPER_ADMIN_PASSWORD
cp .env.example .env

# 2. Install backend dependencies
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3. Run the automated security & regression test suite
python3 -m unittest discover -s tests -p "test_*.py" -v

# 4. Start the API + hardened dashboard
uvicorn app.main:app --reload --port 8000
```

Open:
- **Dashboard UI:** `http://localhost:8000/`
- **Interactive API Docs (dev/test only by default):** `http://localhost:8000/docs`
- **Bootstrap Super Admin:** configured strictly via `BOOTSTRAP_SUPER_ADMIN_EMAIL` / `BOOTSTRAP_SUPER_ADMIN_PASSWORD` in `.env` (rotate immediately on first login via the banner or `POST /api/v1/auth/rotate-password`).

---

## Frontend Status

`frontend/` currently contains the TypeScript type scaffold (`src/types/api.ts`), strict `tsconfig.json`, fixed `package.json` (`postcss@^8.4.47`), and reproducible `package-lock.json`. The React + Vite application entrypoint is scheduled for **P1** (incremental migration off `backend/app/static/index.html`).

---

## Roadmap

- **Phase 1 (P0 Hardening & CI):** Complete on `security/p0-hardening`.
- **P1:** React/Vite frontend migration + PostgreSQL runtime connection pooling & RLS.
- **P2:** Cherry-picked modular OSINT adapters (Domain, IP, Email, Username, Web, Phone w/ `phonenumbers`) + Evidence Vault & PDF reports.
- **P3+:** Multi-cell HQ/Cyber Cell governance (`005`), isolated workers (`006`) with DB/Redis nonce store, AI correlation engine.
