# CYBER INTEL AI

> **"One Platform. Multiple Intelligence Sources. Smarter Investigations."**

An authorised law-enforcement OSINT orchestration and digital intelligence investigation platform with permanent Officer ID issuance (`CIA-OFF-YYYY-NNNNNN`), strict Admin-gated onboarding, Role-Based Access Control (RBAC), case-level isolation, and SHA-256 hash-chained tamper-evident audit logging.

---

## Implemented in Phase 1 (Foundation — Tested & Working)

- **Authentication & Pending-Gated Onboarding**
  - Official email/password registration (`scrypt` salted hashing) and Google OAuth 2.0 ID-token verification adapter.
  - **Zero auto-access:** New Email and Google sign-ups enter `pending` status with `officer_id = NULL` and zero intelligence permissions until an Admin verifies credentials offline and approves the account.
- **Unique, Collision-Resistant, Immutable Officer IDs**
  - Atomic sequential generation (`CIA-OFF-2026-000001`, `CIA-OFF-2026-000002`, …) enforced by DB unique constraints and `BEFORE UPDATE` immutability triggers.
- **Role-Based Access Control (RBAC)**
  - Five roles: `super_admin`, `admin`, `senior_officer`, `investigating_officer`, and read-only `auditor`.
  - Self-escalation prevention and server-side revocable JWT sessions (`sessions` table).
- **Admin Control Panel & Tamper-Evident Audit Engine**
  - Live overview metrics, officer search, approve/reject queue, role updates, account suspension, and immediate session revocation.
  - Append-only `audit_logs` protected by DB `BEFORE UPDATE / DELETE` triggers + SHA-256 hash chaining (`GET /api/v1/admin/audit-logs/verify`).
- **Dark Intelligence Dashboard UI**
  - Built-in responsive dark-navy UI served directly at `/` for non-technical officers and administrators, alongside a React/TypeScript frontend scaffold in `frontend/`.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full Auth provider pricing comparison, free-tier infrastructure limits, 6-phase roadmap, and Indian legal compliance posture.

---

## Quick Start (Local Development)

```bash
# 1. Copy environment template
cp .env.example .env

# 2. Install backend dependencies
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3. Run the automated test suite (7/7 tests)
python3 -m unittest discover -s tests -p "test_*.py" -v

# 4. Start the API + Dark Intelligence Dashboard
uvicorn app.main:app --reload --port 8000
```

Open:
- **Dashboard UI:** `http://localhost:8000/`
- **Interactive API Docs (Swagger):** `http://localhost:8000/docs`
- **Default dev Super Admin** (configured in `.env.example`, change immediately): `superadmin@cyberintel.gov.in` / `ChangeMe!Strong2026`

---

## Production Deployment (Free-Tier Compatible)

1. **PostgreSQL (Neon Free — permanent 1 GB free tier):**
   Apply `backend/migrations/001_phase1_foundation.sql` to your Neon or Supabase PostgreSQL database.
2. **Backend (Render Web Service / Docker / Gov Cloud VM):**
   Set `DATABASE_URL`, a 48-byte `JWT_SECRET_KEY`, `GOOGLE_OAUTH_CLIENT_ID`, and `CORS_ORIGINS` as server-side environment secrets.
3. **CI/CD:**
   `.github/workflows/ci.yml` automatically runs the backend test suite and frontend TypeScript typecheck on every push and pull request.

---

## Roadmap

- **Phase 1 (Complete):** Repo structure, PostgreSQL schema, Auth & Google OAuth pending gate, Unique Officer IDs, RBAC, Admin approval/suspension/revocation, Tamper-evident Audit Logs, Phase 1 tests & CI.
- **Phase 2:** Expanded Admin investigation monitoring & security anomaly alerts.
- **Phase 3:** Modular OSINT adapters (Phone, Email, Username, Domain/RDAP/DNS/CT, IP/ASN, Public Web, Threat Intel).
- **Phase 4:** Provider-independent AI correlation engine, entity resolution, and interactive relationship graph.
- **Phase 5:** Evidence Vault (SHA-256 snapshots) & court-ready PDF report generation.
- **Phase 6:** Security penetration tests, load tests, and production hardening.
