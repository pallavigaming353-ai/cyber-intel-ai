# Development Changelog

## `feature/p2-osint-engine` (P2-A through P2-D — Working OSINT Intelligence Engine)

### Added
- **OSINT Core & Orchestrator:** `backend/app/osint/{base,validators,tool_runner,registry,orchestrator}.py` — unified observation schema, strict identifier normalization, 6-tool allowlisted CLI runner (`shell=False`, arg regex, stripped env, timeouts/byte caps), 25-provider registry, bounded concurrent execution with retries, cancellation, rate limiting, and partial-result safety.
- **OSINT Providers:** `backend/app/osint/providers/{domain,username,email,ip,web,phone,mock_provider}.py` — live keyless adapters (RDAP, DNS DoH/`dnspython`, CT `crt.sh`, GitHub, GitLab, Email MX/SPF/DMARC, IP RDAP/`ipwho.is`, Wayback, urlscan.io, SSRF-pinned page metadata, offline `python-phonenumbers`), optional key-gated adapters (HIBP, IPinfo, AbuseIPDB, VirusTotal, GreyNoise, Google CSE), allowlisted CLI adapters (`subfinder`, `dnsx`, `amass`, `maigret`, `sherlock`, `theHarvester`), and explicit opt-in `mock_offline_test`.
- **Evidence Vault:** `backend/app/evidence/vault.py` — content-addressed SHA-256 blobs (`0o444`), path-traversal guard, per-case duplicate detection, integrity re-verification, `409 Conflict` refusal on tampering, and audit logging.
- **Entity Correlation & Reporting:** `backend/app/correlation/engine.py` (graph nodes/edges, `confirmed_exact`/`corroborated`/`possible_lead`, rationale/limitations, attribution disclaimer, chronological timeline) and `backend/app/reporting/pdf_generator.py` (JSON report with `integrity_sha256` and pure-Python multi-page PDF 1.4).
- **Database Migration & API Router:** `backend/migrations/003_osint_intelligence_engine.sql` (`run_id_counters`, `evidence_id_counters`, `generate_next_prefixed_id()`, `osint_runs`, `provider_executions`, `osint_observations`, `evidence_artifacts`, `intel_entities`, `intel_relationships`, `timeline_events`, `case_reports`) and `backend/app/routers/osint.py` (17 case-authorized routes).
- **React Workspace UI:** `frontend/src/api/osint.ts`, `frontend/src/pages/ProvidersPage.tsx`, and `frontend/src/pages/CaseWorkspacePage.tsx` (Run Wizard & Provider Status, Observations + Source/Confidence Inspector Modal + Analyst Verify, Evidence Vault, interactive SVG Entity Graph, Timeline, JSON/PDF Reports).
- **Tests:** `backend/tests/test_p2_osint.py` (unit, mocked providers, full SQLite E2E workflow + tamper `409` + cross-case `403`, opt-in live public smoke tests, live PG15 migration `003` + concurrent ID generation).
- **Docs:** `docs/{TOOL_INVENTORY,TOOL_EVALUATION,API_INTEGRATIONS,SECURITY_AND_PRIVACY,TEST_RESULTS}.md`.

### Changed
- `backend/requirements.txt`: Added `phonenumbers>=8.13.0` and `dnspython>=2.6.0`.
- `backend/app/config.py`, `.env.example`, `.gitignore`: Added server-side OSINT/Evidence Vault settings and ignored runtime `data/`.
- `backend/app/security_net.py`: Added `safe_get_json()` with hop-0 + redirect DNS pinning and cross-origin credential stripping.
- `backend/app/database.py`: Mirrored migration `003` into SQLite schema and added `generate_next_run_id()` / `generate_next_evidence_id()`.
- `backend/app/main.py`: Wired `EvidenceVault`, `InvestigationOrchestrator`, and `osint.router`.
- `frontend/src/{types/api.ts,App.tsx,layouts/AppLayout.tsx,pages/CasesPage.tsx}`: Added P2 TS contracts and routed `providers` + `workspace`.
- `.github/workflows/ci.yml`: Added `tests/test_p2_osint.py` to SQLite job and migration `003` + `LivePostgres15P2OSINTTests` to PG15 job.

## `feature/p1-frontend-postgres` (P1a + P1b)

### Added
- **P1a React + TypeScript + Vite Frontend:** `frontend/index.html`, `vite.config.ts`, `tailwind.config.js`, `postcss.config.js`, `src/{main.tsx,index.css,App.tsx}`, `src/api/{client,auth,investigations,admin}.ts`, `src/auth/AuthContext.tsx`, `src/hooks/useAsync.ts`, `src/components/{AlertBanner,Badge,Modal,States}.tsx`, `src/layouts/AppLayout.tsx`, `src/pages/{AuthPage,RotatePasswordPage,DashboardPage,CasesPage,AdminOverviewPage,AdminOfficersPage,AdminAuditPage}.tsx`.
- **P1b PostgreSQL Integration Tests:** `backend/tests/test_postgres_integration.py` (6 live PostgreSQL 15 tests).
- **Documentation:** `docs/P1A_FRONTEND_MIGRATION.md`, `docs/P1B_POSTGRESQL_RUNTIME.md`, `docs/DATABASE_MIGRATIONS.md`, `docs/SECURITY_REVIEW.md`, `docs/CI_TEST_RESULTS.md`, `docs/PHASE_COMPLETION.md`, `docs/DEVELOPMENT_CHANGELOG.md`.

### Changed
- `backend/requirements.txt`: Added `psycopg[binary]>=3.2.0` and `psycopg-pool>=3.2.0`.
- `backend/app/database.py`: Added pooled PostgreSQL support (`psycopg_pool.ConnectionPool`), `schema_migrations` SHA-256 tracking, `pg_advisory_xact_lock`, `bool_val()`, and `ping()` health diagnostics.
- `backend/app/routers/auth.py`: Updated boolean inserts/updates to `db.bool_val(False)` and handled PostgreSQL `TIMESTAMPTZ` `datetime` objects in login lockout checks.
- `backend/app/main.py`: Added FastAPI `lifespan` pool shutdown, DB dialect/health fields in `/api/v1/health`, and `frontend/dist` static serving with `backend/app/static/` fallback.
- `backend/tests/test_p0_security.py`: Implemented live PostgreSQL 15 `test_14_postgres_case_isolation_live` and updated `test_01` to verify both built React bundle and hardened fallback `static/app.js`.
- `Dockerfile`: Upgraded to multi-stage build (`node:22-alpine` → `python:3.11-slim`) shipping `frontend/dist` under non-root user `cia`.
- `.github/workflows/ci.yml`: Added PostgreSQL 15 service container job applying migrations `001` and `002` and running live PG integration tests; upgraded frontend job to enforce `npm run build` and unsafe-pattern grep.
- `frontend/src/types/api.ts`: Expanded strict TS API contracts for all auth, case, admin, and audit endpoints.

## `security/p0-hardening` (Phase 1 P0)
- `03c3e69`: Added `docs/phase_0_2_pr_comparative_audit.md`.
- `a1edcb4`: Hardened auth cookies/CSRF, local RS256 Google JWKS, RBAC hierarchy, XSS/CSP, SSRF guard (`security_net.py`), cross-process nonce replay guard (`replay.py`), case isolation, and migration `002_p0_security_hardening.sql`.
- `9858777`: Fixed `postcss` pin (`^8.4.47`), committed `frontend/package-lock.json`, added non-root `Dockerfile`, `.dockerignore`, `render.yaml`, and CI checks.
- `24cd778`: Added `backend/tests/test_p0_security.py`.
