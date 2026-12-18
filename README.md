# CYBER INTEL AI

> **"One Platform. Multiple Intelligence Sources. Smarter Investigations."**

An authorised law-enforcement OSINT orchestration and digital intelligence investigation platform with permanent Officer ID issuance (`CIA-OFF-YYYY-NNNNNN`), strict Admin-gated onboarding, Role-Based Access Control (RBAC), complete Admin Control Panel monitoring, live modular OSINT intelligence engines, a 13-check **Live System Test** diagnostic console, and SHA-256 hash-chained tamper-evident audit logging.

---

## Implemented vs. Pending Features

### Phase 1 — Foundation (`main` branch, Tested & Working)
- Pending-gated Email/Password (`scrypt`) & Google OAuth 2.0 onboarding (zero auto-access).
- Collision-resistant, DB-enforced immutable Officer IDs (`CIA-OFF-YYYY-NNNNNN`).
- 5-role RBAC (`super_admin`, `admin`, `senior_officer`, `investigating_officer`, read-only `auditor`), case-level isolation, and server-side revocable JWT sessions.
- Append-only, SHA-256 hash-chained audit logs with integrity verification.

### Phase 2 — Complete Admin Control Panel (Tested & Working)
- Officer management, unique Officer ID search, registration approval/rejection, department/role updates, suspension, and immediate session revocation.
- Complete investigation monitoring, officer-wise search history, case-wise chronological history, security alerts & burst-search detection, report export logs, audit verification, and Admin activity history.

### Phase 3 — Live OSINT Engine + Live System Test + PostgreSQL/Render Readiness (Tested & Working)
- **Live Domain Intelligence:** RDAP (`rdap.org`), Google DNS-over-HTTPS (`A`/`AAAA`/`MX`/`NS`/`TXT`), Certificate Transparency (`crt.sh`).
- **Live IP Intelligence:** Public IP validation (blocks private/loopback/reserved), ASN & approximate network geolocation (`ipwho.is` with explicit network-level disclaimer), ARIN/RIR RDAP, Reverse DNS (`PTR`), optional server-side AbuseIPDB v2.
- **Live Email Intelligence:** Syntax, disposable domain check, `MX`, `SPF`, `DKIM` (common selectors), `DMARC`, optional server-side HIBP v3 (metadata only).
- **Prepared Modular Adapters:** Phone (live E.164 + country prefix), Username, Social Media, Web (`GOOGLE_CSE_API_KEY`), Threat (`VIRUSTOTAL_API_KEY`, `OTX_API_KEY`).
- **CYBER INTEL AI — LIVE SYSTEM TEST:** Admin-only 13-check real diagnostic page with `RUN ALL SYSTEM TESTS` and individual check buttons, response latency, timestamps, and zero secret exposure.
- **Dual-Dialect PostgreSQL + SQLite:** Native `psycopg` v3 PostgreSQL support (`migrations/001`, `002`, `003`) for Neon PostgreSQL + Render Blueprint (`render.yaml`) and `Dockerfile`.

### Pending (Phases 4–6)
- **Phase 4:** Provider-independent AI correlation engine, entity resolution, and interactive relationship graph UI.
- **Phase 5:** Evidence Vault immutable snapshots & court-ready PDF report generation.
- **Phase 6:** Full security/load testing and production hardening.

---

## Secure Initial Super Admin Bootstrap

Default credentials are **never** published in documentation or hardcoded in production.
1. Set `BOOTSTRAP_SUPER_ADMIN_EMAIL` and a strong one-time `BOOTSTRAP_SUPER_ADMIN_PASSWORD` in your server environment (e.g., Render Environment Secrets).
2. On first startup against an empty database, the backend creates the initial `super_admin` (`CIA-OFF-YYYY-000001`) with `must_rotate_password = true`.
3. Sign in at `/` and immediately rotate the password via the mandatory rotation banner (`POST /api/v1/auth/rotate-password`), then remove `BOOTSTRAP_SUPER_ADMIN_PASSWORD` from Render env vars.

---

## Deployment to Render + Neon PostgreSQL

1. Create a free PostgreSQL database on [Neon](https://neon.tech) (permanent 1 GB free tier) and copy its `postgresql://...?sslmode=require` connection string.
2. Push this repository to GitHub (`cyber-intel-ai`).
3. On [Render](https://render.com), choose **New → Blueprint**, connect `cyber-intel-ai`, and set the secret env vars (`DATABASE_URL`, `BOOTSTRAP_SUPER_ADMIN_EMAIL`, `BOOTSTRAP_SUPER_ADMIN_PASSWORD`, `CORS_ORIGINS`, and optional `GOOGLE_OAUTH_CLIENT_ID` / OSINT API keys).
4. Note Render Free Web Service limits: 750 hrs/mo, spins down after 15 minutes of inactivity (~60s cold start), and ephemeral local disk (all persistent data lives in Neon PostgreSQL).

---

## Local Development & Automated Tests

```bash
cp .env.example .env
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run all 16 unit and integration tests (Phases 1–3 + Deploy Readiness)
python3 -m unittest discover -s tests -p "test_*.py" -v

# Start local server
uvicorn app.main:app --reload --port 8000
```
