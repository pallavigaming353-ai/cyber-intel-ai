# CYBER INTEL AI

> **"One Platform. Multiple Intelligence Sources. Smarter Investigations."**

An authorised law-enforcement OSINT orchestration and digital intelligence investigation platform with permanent Officer ID issuance (`CIA-OFF-YYYY-NNNNNN`), strict Admin-gated onboarding, Role-Based Access Control (RBAC), complete Admin Control Panel monitoring, live modular OSINT intelligence engines, and SHA-256 hash-chained tamper-evident audit logging.

---

## Implemented vs. Pending Features

### Phase 1 — Foundation (`main` branch, Tested & Working)
- Pending-gated Email/Password (`scrypt`) & Google OAuth 2.0 onboarding (zero auto-access).
- Collision-resistant, DB-enforced immutable Officer IDs (`CIA-OFF-YYYY-NNNNNN`).
- 5-role RBAC (`super_admin`, `admin`, `senior_officer`, `investigating_officer`, read-only `auditor`), case-level isolation, and server-side revocable JWT sessions.
- Append-only, SHA-256 hash-chained audit logs with integrity verification.

### Phase 2 — Complete Admin Control Panel (`feat/phase2-admin-and-phase3-osint`, Tested & Working)
- Officer management & search by Officer ID (`CIA-OFF-...`), name, email, status, or department.
- Registration approval/rejection with mandatory offline credential verification notes.
- Department & role management with self-escalation protection.
- Complete investigation monitoring (`GET /api/v1/admin/investigations`).
- Officer-wise search history (`GET /api/v1/admin/officers/{id}/history`).
- Case-wise chronological investigation history (`GET /api/v1/admin/cases/{case_id}/history`).
- Search timestamps & lawful investigation purposes logged on every run.
- Security alerts & suspicious burst-search monitoring (`GET /api/v1/admin/security-alerts`).
- Report download & export activity logs (`POST /api/v1/investigations/{case_id}/export`, `GET /api/v1/admin/exports`).
- Account suspension, immediate session revocation, SHA-256 audit log verification, and dedicated Admin activity history (`GET /api/v1/admin/activity`).

### Phase 3 — Live OSINT Intelligence Engine (`feat/phase2-admin-and-phase3-osint`, Tested & Working)
- **Live Module D — Domain Intelligence:** RDAP (`rdap.org`), Google DNS-over-HTTPS (A/AAAA/MX/NS/TXT), and Certificate Transparency (`crt.sh`).
- **Live Module E — IP Intelligence:** Public IP validation (blocks RFC1918/loopback/reserved), ASN & approximate network geolocation (`ipwho.is`, explicitly labelled as network-level, never physical location), ARIN/RIR RDAP, Reverse DNS (PTR), and optional server-side AbuseIPDB v2 (`ABUSEIPDB_API_KEY`).
- **Live Module B — Email Intelligence:** RFC syntax & disposable-domain check, MX, SPF, DKIM (common public selectors), DMARC, and optional server-side Have I Been Pwned v3 (`HIBP_API_KEY`) metadata-only breach indicator.
- **Prepared Modular Adapters:** Phone Intelligence (live local E.164 validation & ITU country prefix + carrier/scam adapter slot; no KYC/CDR/live location), Username, Social Media, Web (`GOOGLE_CSE_API_KEY`), and Threat Intelligence (`VIRUSTOTAL_API_KEY`, `OTX_API_KEY`).
- Strict provenance on every finding (`source_name`, `source_url`, `collected_at`, `data_status`: `found` | `not_found` | `unavailable` | `rate_limited` | `not_configured`).

### Pending (Phases 4–6)
- **Phase 4:** Provider-independent AI correlation engine, entity resolution, and interactive relationship graph UI.
- **Phase 5:** Evidence Vault immutable snapshots & formatted court-ready PDF report generator.
- **Phase 6:** Full penetration/load testing and production cloud deployment.

---

## Quick Start & Testing

```bash
cp .env.example .env
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run all Phase 1 + Phase 2 + Phase 3 automated tests (11/11 tests)
python3 -m unittest discover -s tests -p "test_*.py" -v

# Start the API + Dark Intelligence Dashboard
uvicorn app.main:app --reload --port 8000
```

- **Dashboard UI:** `http://localhost:8000/`
- **API Docs (Swagger):** `http://localhost:8000/docs`
- **Production Migrations:** Apply `backend/migrations/001_phase1_foundation.sql` followed by `backend/migrations/002_phase2_phase3_osint_and_monitoring.sql` to PostgreSQL (Neon/Supabase).
