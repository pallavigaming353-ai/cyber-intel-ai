# CYBER INTEL AI — Architecture & Technology Evaluation

> **Tagline:** *"One Platform. Multiple Intelligence Sources. Smarter Investigations."*
> **Purpose:** Authorised law-enforcement OSINT orchestration, digital intelligence correlation, evidence preservation, and accountable administrative oversight.

---

## 1. Authentication Provider Evaluation (Verified Pricing & Limits)

Phone OTP is **never free at production scale**—especially for Indian mobile numbers (`+91`), which require TRAI DLT entity/template registration and per-SMS carrier fees.

| Provider | Free Tier Limit | Google OAuth (Free?) | Phone / SMS OTP Cost | Security & Production Suitability |
| :--- | :--- | :--- | :--- | :--- |
| **Supabase Auth** *(Recommended)* | **50,000 MAU**; 500 MB Postgres; 5 GB egress (pauses after 7 days idle on Free) | Yes (unlimited social providers) | Bring-your-own SMS provider (Twilio, Vonage, **MSG91** ~₹0.17–₹0.25/SMS in India + DLT). Phone MFA requires paid plan. | Full user data ownership inside PostgreSQL; Custom Access Token (JWT) hooks; easy migration to self-hosted Supabase for government on-prem residency. |
| **Clerk** | **50,000 MRU** (Monthly Retained Users); up to 3 social providers | Yes (up to 3 providers on Hobby) | **Not available on Hobby.** Requires Pro ($25/mo) + $0.01/SMS (US/CA) or market rate internationally. | Excellent DX, but MFA, passkeys, and SMS are locked behind Pro ($25/mo); harder to self-host for law-enforcement data residency. |
| **Firebase Authentication** | **50,000 MAU** (Blaze w/ Identity Platform); Spark capped at 3,000 DAU | Yes | **Requires Blaze (paid) plan.** Only 10 SMS/day free (~300/mo); then **$0.07/SMS in India** ($0.01 US/CA). | Strong global reliability, but India SMS cost (~₹6/SMS) is ~25× higher than Indian DLT SMS gateways, and auth cannot be self-hosted outside GCP. |
| **Self-Hosted FastAPI Auth + Google OAuth** *(Phase 1 Built-in)* | **$0** (runs inside your own backend + PostgreSQL) | Yes (direct Google OAuth 2.0 ID-token verification) | Pluggable adapter (MSG91 / NIC Sandes / Gov SMS gateway) | Zero vendor lock-in, full Indian data sovereignty, immediate server-side session revocation (`sessions` table), and zero external auth dependency. |

### Recommendation
- **Primary Production Auth:** **FastAPI First-Party Auth + Google OAuth 2.0** (with optional **Supabase Auth** JWT verification mode) backed by PostgreSQL.
- **Why:** Law-enforcement platforms require strict admin-gated onboarding (`PENDING -> APPROVED`), instant session revocation, permanent Officer IDs (`CIA-OFF-YYYY-NNNNNN`), and Indian data-residency portability. Relying on Google OAuth solely for *identity verification* while gating all access through our own PostgreSQL `officers` + `sessions` + `audit_logs` tables guarantees that **Google sign-in never auto-grants investigator access**.

---

## 2. Full-Stack Architecture & Free-Tier Resource Analysis

| Layer | Technology | Free-Tier Hosting Option | Actual Free-Tier Limits | Production Scale Upgrade Path |
| :--- | :--- | :--- | :--- | :--- |
| **Frontend** | React 18 + TypeScript + Tailwind CSS (Vite / Next.js) | Vercel Hobby / Cloudflare Pages | 100 GB bandwidth/mo (Vercel Hobby, non-commercial); unlimited static requests (CF Pages) | Vercel Pro ($20/mo) or self-hosted Nginx/Docker |
| **Backend API** | Python 3.11 + **FastAPI** + Uvicorn | Render Free Web Service | 750 hrs/mo; spins down after 15 min idle (~60s cold start); no persistent disk | Render Starter ($7/mo) or Govt Cloud VM (NIC / AWS Mumbai `ap-south-1`) |
| **Database** | **PostgreSQL 15+** (SQLite for local dev/CI) | **Neon Free** *(preferred over Render Free DB, which expires after 30 days)* | 1 GB storage/project, 100 CU-hrs/mo, scales to zero after 5 min idle, permanent free tier | Neon Launch / Supabase Pro ($25/mo) / Managed RDS PostgreSQL |
| **OSINT Adapters** | Modular Python async adapters (`backend/app/osint/`) | Free API tiers (RDAP, DNS, CRT.sh, URLhaus, AbuseIPDB free, VirusTotal free) | Rate-limited (e.g., VirusTotal 4 req/min, 500/day; AbuseIPDB 1,000/day) | Paid API tiers + Redis caching + Celery/RQ background workers |
| **AI Correlation** | Provider-independent interface (`AIProvider`) | Disabled / Local Ollama / Gemini API free tier | Core platform operates 100% independently if AI is offline | Self-hosted LLM (vLLM/Ollama) or enterprise API with zero-retention |

---

## 3. System Architecture Diagram

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                        CYBER INTEL AI — Web Dashboard                        │
│          (Dark Intelligence UI — Officer Workspace & Admin Console)          │
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │ HTTPS / Bearer JWT
┌──────────────────────────────────────▼───────────────────────────────────────┐
│                         FastAPI Orchestration Layer                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
│  │ Auth & OAuth │  │ RBAC & Case  │  │ Admin & ID   │  │ Tamper-Evident   │  │
│  │   Service    │  │ Access Guard │  │   Generator  │  │   Audit Engine   │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └────────┬─────────┘  │
│         │                 │                 │                   │            │
│  ┌──────▼─────────────────▼─────────────────▼───────────────────▼─────────┐  │
│  │  [Phase 3+] Modular OSINT Engine (Phone, Email, User, Domain, IP, Web) │  │
│  │  [Phase 4+] Provider-Independent AI Correlation & Graph Engine         │  │
│  │  [Phase 5+] Evidence Vault (SHA-256) & PDF Report Generator            │  │
│  └──────────────────────────────────┬─────────────────────────────────────┘  │
└─────────────────────────────────────┼────────────────────────────────────────┘
                                      │
┌─────────────────────────────────────▼────────────────────────────────────────┐
│               PostgreSQL (Production) / SQLite (Dev & CI)                    │
│  officers │ sessions │ audit_logs (hash-chained, append-only) │ cases        │
│  evidence_records │ osint_runs │ entity_links (Phase 3–5)                    │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Security, Integrity & Indian Legal Compliance

1. **Zero Auto-Access on OAuth:** Every new registration (Email or Google OAuth) enters `status = 'PENDING'` with `officer_id = NULL`. No investigation endpoint is accessible until an `Admin` or `Super Admin` completes offline credential verification and approves the account.
2. **Collision-Resistant, Immutable Officer IDs:** Generated atomically upon approval (`CIA-OFF-2026-000001`). Enforced by a database `UNIQUE` constraint and PostgreSQL `BEFORE UPDATE` trigger blocking any modification once assigned.
3. **Tamper-Evident Audit Logging:** Every sensitive event (login, failed login, unauthorized access attempt, approval, role change, suspension, session revocation, case creation, export) writes an append-only row chained via `SHA-256(prev_hash || canonical_payload)`. PostgreSQL triggers reject `UPDATE`/`DELETE` on `audit_logs`, and `/api/v1/admin/audit-logs/verify` recomputes the entire chain to detect tampering.
4. **Lawful OSINT Boundaries (India — IT Act 2000, DPDP Act 2023, BSA 2023):**
   - Strictly public or explicitly authorised sources only.
   - Never retrieves telecom KYC, CDRs, private inbox contents, passwords, or live GPS location.
   - Approximate IP geolocation is explicitly labelled as network-level, never physical suspect location.
   - Never auto-classifies any individual as a criminal based on OSINT matches.
   - Evidence records preserve SHA-256 hashes, timestamps, and collection methods separately from AI summaries to align with digital evidence integrity standards (Section 63, Bharatiya Sakshya Adhiniyam, 2023).

---

## P2 OSINT Intelligence Engine Addendum (`feature/p2-osint-engine`)

```text
React Workspace (ProvidersPage / CaseWorkspacePage)
        │  HttpOnly Cookie + X-CSRF-Token (or CLI Bearer)
        ▼
FastAPI Router: /api/v1/osint/* & /api/v1/investigations/{case_id}/*
        │  _load_authorized_case() + RBAC + audit alerts
        ▼
InvestigationOrchestrator (ThreadPoolExecutor, timeouts, retries, cancel, rate limit)
   ├── ProviderRegistry (25 adapters: live keyless, key-gated, CLI, explicit mock)
   ├── ControlledToolRunner (6-tool allowlist, shell=False, safe env, byte cap)
   ├── safe_get_json() (hop-0 + redirect DNS pinning, cross-origin header stripping)
   ├── EvidenceVault (SHA-256 content-addressed blobs, 0o444, duplicate & tamper checks)
   ├── Correlation Engine (entities, relationships w/ match_strength & disclaimer, timeline)
   └── Reporting Engine (JSON w/ integrity_sha256 + pure-Python PDF 1.4)
        │
        ▼
Dual-Dialect DB (SQLite dev / PostgreSQL 15 pooled via psycopg_pool) — Migration 003
```
