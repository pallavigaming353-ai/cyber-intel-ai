# CYBER INTEL AI — Phase 0.2: PR #1 Comparative Audit & Implementation Plan

> **Repository:** `pallavigaming353-ai/cyber-intel-ai`
> **Baseline:** `main` @ `86fdff3` (prior report: [codebase_audit_report.md](file:///home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/892d3ebe-42f8-4e8b-9866-a9b3310fca71/codebase_audit_report.md))
> **Compared PR:** Draft PR #1 — `feat/postgres-live-diagnostics-and-render-deploy` @ `84842e0` (*"Staging review: Cyber Intel AI intelligence engine and security hardening"*)
> **Diff Size:** **55 files changed** (**41 added, 14 modified, 0 deleted**), **+16,903 / −393 lines**, **12 commits**
> **Read-Only Note:** Saved as an artifact rather than writing `docs/phase_0_2_pr_comparative_audit.md` inside the repository so zero repository files were modified. Approve to copy into `docs/` when ready.

---

## 1. Executive Summary

Draft PR #1 transforms the Phase 1 foundation into a large multi-phase codebase adding **dual-dialect PostgreSQL (`psycopg` v3)** support, **five new SQL migrations (`002`–`006`)**, **HQ & Cyber Cell multi-cell RBAC**, **a working Phase 2/3 live public OSINT engine** (Domain, IP, Email, Username via GitHub/GitLab, Web metadata), **a multi-tool intelligence orchestration engine** (IntelOwl/OpenCTI/MISP adapters + Subfinder/BBOT/Nuclei isolated worker design), **a zero-dependency PDF 1.4 generator**, **an Admin 13-check Live System Test panel**, and **60 new tests** (**67 total: 58 pass, 9 skipped live-PG tests, 0 failures** in an isolated venv).

However, **PR #1 should NOT be merged as-is.** While it legitimately resolves hardcoded bootstrap password defaults (`SEC-02`), adds PostgreSQL advisory locking + timestamp normalization for audit logs (`SEC-08`), and introduces strong SSRF pinning for web fetches, it **leaves several critical/high security defects unresolved**, **dramatically expands the Stored XSS attack surface** (untrusted external OSINT/web data injected into `.innerHTML` inside a 1,129-line dashboard), **fails CI on the exact same broken `postcss@^10.4.47` pin**, and introduces **new RBAC/worker-replay gaps** (`HQ_ADMIN` cell-assignment bypass, advisory-only `must_rotate_password`, and in-process worker nonce cache with `--workers 2`).

**Recommended Baseline:** **Selected, hardened changes from PR #1** staged onto `main` after P0 security hotfixes and CI repair — **not** a blind full merge of PR #1 and **not** rewriting from `main` from scratch.

---

## 2. Complete PR #1 Diff Assessment (All 55 Changed Files)

### 2.1 Commit History (12 commits, oldest → newest)

| Commit | Summary |
| :--- | :--- |
| `d28db4c` | Phase 2 Admin Control Panel monitoring, history, security alerts, export logs |
| `ad40be1` | Phase 3 live Domain/IP/Email OSINT modules, modular adapters, rate limiting, dashboard UI |
| `3d14cb7` | Comprehensive role, OSINT, outage/error, admin monitoring & UI tests |
| `4e10c72` | Dual-dialect PostgreSQL (`psycopg` v3), mandatory password rotation, Render Blueprint, Dockerfile |
| `9b5fa5e` | Admin-only 13-check Live System Test page, public OSINT presets, deploy readiness tests |
| `df55876` | Normalize PostgreSQL `TIMESTAMPTZ` in SHA-256 chain & serialize concurrent appends |
| `b4ca3e8` | Migration 004 `case_id_counters`, `schema_migrations` tracking, strict bootstrap password |
| `9c081bf` | Phase 2 OSINT quality engine, live public adapters, workflow APIs, PDF case reporting |
| `1b79b93` | HQ & Cyber Cell multi-cell RBAC, case-free OSINT search tracking, HQ inspection workflow |
| `afc24d6` | Harden SSRF pinned-IP/redirects, HQ RBAC isolation, Case ID/scope validation, PG overview date filter |
| `4bff6d6` | Advanced multi-tool intelligence engine, P0/P1 adapters, correlation, cell-isolated KG, reasoning |
| `84842e0` | Security fixes: HQ inspection scope/cancel RBAC, SSRF DNS default, worker nonce, STIX 2.1 |

### 2.2 Complete File Inventory (42 Added, 13 Modified, 0 Deleted)

#### Modified Files (13)

| File | Delta | Summary of Changes |
| :--- | ---: | :--- |
| `README.md` | +93 / −? | Updated to remove hardcoded dev password; documents Render Blueprint & mandatory rotation |
| `backend/app/audit.py` | +40 / −? | Added `normalize_audit_timestamp()` and `pg_advisory_xact_lock` on PostgreSQL appends |
| `backend/app/config.py` | +83 / −? | Default bootstrap password set to `""`; added OSINT, IntelOwl/OpenCTI/MISP, worker & Nuclei settings |
| `backend/app/database.py` | +621 / −? | Dual-dialect SQLite + PostgreSQL (`psycopg` v3), `?`→`%s` translator, `schema_migrations` checksum tracker, strict bootstrap guard |
| `backend/app/main.py` | +51 / −? | Mounted 4 new routers, injected OSINT/Intel orchestrators, lazy `__getattr__("app")` factory |
| `backend/app/models.py` | +193 / −? | Added `HQ_ADMIN`, `CELL_ADMIN` roles, `must_rotate_password`, `cyber_cell_id`, OSINT/governance Pydantic schemas |
| `backend/app/rbac.py` | +31 / −? | Dict/Row helper `_row_val()`, `datetime` normalization, `cyber_cell_id` & `must_rotate_password` mapping |
| `backend/app/routers/admin.py` | +288 / −? | Added 5 monitoring/history/alerts/exports/activity endpoints; `HQ_ADMIN` & `custom_permissions` guards |
| `backend/app/routers/auth.py` | +74 / −? | Dual-dialect bool handling; added `POST /api/v1/auth/rotate-password` |
| `backend/app/routers/investigations.py` | +539 / −? | Added findings, finding verify, timeline, graph, JSON export, and PDF export endpoints |
| `backend/app/static/index.html` | +1079 / −? | Expanded single-file UI from 487 → **1,129 lines** adding OSINT, Intel Engine, HQ/Cell, Monitoring, System Test panels |
| `backend/requirements.txt` | +3 / −1 | Uncommented `psycopg[binary]>=3.2.0` |
| `frontend/src/types/api.ts` | +37 | Added `DataStatus`, `OSINTFindingRecord`, `OSINTRunResponse` |

*(Note: `backend/app/security.py`, `.github/workflows/ci.yml`, `frontend/package.json`, and `frontend/tsconfig.json` were **not modified**.)*

#### Added Files (42)

- **Backend — OSINT Package (8):** `backend/app/osint/__init__.py` (1), `base.py` (379), `engine.py` (111), `domain.py` (279), `email_intel.py` (311), `ip_intel.py` (279), `adapters_scaffold.py` (665), `quality.py` (555).
- **Backend — Advanced Intelligence Engine (9):** `backend/app/intel/__init__.py` (1), `schema.py` (401), `workers.py` (375), `adapters_p0.py` (602), `adapters_p1.py` (582), `correlation.py` (386), `knowledge_graph.py` (491), `reasoning.py` (186), `orchestrator.py` (733).
- **Backend — Reporting (2):** `backend/app/reporting/__init__.py` (1), `pdf_generator.py` (249).
- **Backend — New Routers (4):** `backend/app/routers/osint.py` (587), `org_governance.py` (1,067), `intelligence.py` (640), `system_test.py` (327).
- **PostgreSQL Migrations (5):** `002_phase2_phase3_osint_and_monitoring.sql` (71), `003_password_rotation.sql` (10), `004_case_id_counters.sql` (14), `005_hq_cyber_cells_and_inspection.sql` (139), `006_intelligence_engine_and_knowledge_graph.sql` (209).
- **Tests (8):** `test_audit_integrity.py` (450, 11 tests), `test_deploy_readiness.py` (182, 5 tests), `test_hq_cyber_cells_and_inspection.py` (393, 4 tests), `test_intelligence_engine.py` (1,088, 15 tests), `test_osint_quality_and_workflow.py` (638, 5 tests), `test_phase2_phase3.py` (539, 4 tests), `test_pre_cutover_hardening.py` (220, 7 tests), `test_security_audit_corrections.py` (472, 9 tests).
- **Deployment / Workers / Docs (6):** `Dockerfile` (17), `render.yaml` (40), `docker-compose.workers.yml` (104), `workers/Dockerfile` (21), `workers/tool_worker.py` (327), `docs/WORKER_DEPLOYMENT.md` (23).

### 2.3 Functional Areas Added

- **New Backend:**
  - `admin.py`: `/officers/{id}/history`, `/investigations`, `/cases/{id}/history`, `/security-alerts`, `/exports`, `/activity`.
  - `investigations.py`: `/{case_id}/findings`, `/{case_id}/findings/{finding_id}/verify`, `/{case_id}/timeline`, `/{case_id}/graph`, `/{case_id}/export` (JSON), `/{case_id}/export/pdf` (pure-Python PDF 1.4).
  - `osint.py`: `/osint/modules`, `/osint/plan`, `/investigations/{case_id}/osint/run`, `/osint/search` (case-free `CIA-OSINT-YYYY-NNNNNN`), `/osint/my-searches`.
  - `org_governance.py`: `/hq/cells` (create/list), `/hq/officers/{user_id}/assign-cell`, `/hq/inspection-requests` (create/list/records/export), `/cell/overview`, `/cell/officers`, `/cell/searches`, `/cell/inspection-requests` (list/approve/reject/revoke), `/cell/access-history`.
  - `intelligence.py`: `/plan`, `/investigate`, `/jobs`, `/jobs/{job_id}`, `/jobs/{job_id}/cancel`, `/graph`, `/graph/stix`, `/workers/health`, `/active-authorisations` (POST/GET).
  - `system_test.py`: `/run-all`, `/check/{check_id}` (13 live admin diagnostics checks).
- **New Frontend:** Only `frontend/src/types/api.ts` gained 37 lines of OSINT types. **Zero** React components, Vite config, or `package.json` fixes were added; all UI growth went into `backend/app/static/index.html` (+1,079 lines).
- **Database & PostgreSQL:** Dual-dialect SQLite + PostgreSQL (`psycopg` v3) with `schema_migrations` checksum verification, `pg_advisory_xact_lock` for schema migration and audit chain appends, `case_id_counters` (migration `004`), `must_rotate_password` (`003`), `cyber_cells`/`osint_searches`/`hq_inspection_*` (`005`), `intelligence_jobs`/`normalized_evidence`/`kg_*`/`active_scan_authorisations` (`006`). **No PostgreSQL Row-Level Security (RLS) policies exist.**
- **Authentication & Authorization:** Added `HQ_ADMIN` and `CELL_ADMIN` roles, `POST /api/v1/auth/rotate-password`, `must_rotate_password` field, and `custom_permissions` restriction to `SUPER_ADMIN`. **`security.py` is unchanged; no HttpOnly cookies or CSRF tokens exist.**
- **Deployment & Config:** Added `Dockerfile` (Python 3.11-slim, runs as root), `render.yaml` (free tier staging Blueprint; omits worker/IntelOwl/OpenCTI/MISP env vars), `docker-compose.workers.yml` (hardened non-root read-only containers with `cap_drop: ALL`, `no-new-privileges:true`), `workers/Dockerfile`, `workers/tool_worker.py`, `docs/WORKER_DEPLOYMENT.md`.

### 2.4 Test Execution & CI Results

| Verification | Result | Detail |
| :--- | :---: | :--- |
| **GitHub Actions PR #1 CI (`50309988050`)** | **FAILED** | `backend-tests`: PASS. `frontend-typecheck`: **FAIL** — `npm install` fails with `ERESOLVE` on `postcss@^10.4.47` (same bug as `main`). |
| **Isolated local `unittest` (`backend/` cwd)** | **PASS (with skips)** | **67 tests ran in `25.593s` — 58 passed, 9 skipped** (live PostgreSQL tests skipped because `TEST_POSTGRES_*_URL` env vars are unset), **0 failures**. |
| **Running from repo root (`-s backend/tests`)** | **1 import error** | `test_audit_integrity.py` fails to import `app` unless cwd is `backend/` or `PYTHONPATH=backend` (missing `sys.path` guard that `test_phase1.py` has). |

> **Test claim check:** PR description states *"67 tests passed across SQLite and local PostgreSQL 15"*. Locally without PostgreSQL running, 58 pass and 9 live-PG tests are skipped. No tests failed.

---

## 3. Security Reassessment (`codebase_audit_report.md` vs. PR #1)

### 3.1 Status of Original Findings (SEC-01 to SEC-10)

| ID | Original Finding | PR #1 Status | Evidence |
| :--- | :--- | :---: | :--- |
| **SEC-01** | Stored XSS in `static/index.html` | **Still vulnerable (worse)** | No HTML escaping helper exists; `.innerHTML` usage expanded across **1,129 lines** and now renders untrusted external OSINT/web/worker data. No CSP header in `main.py`. |
| **SEC-02** | Hardcoded default Super Admin password | **Fixed** | `config.py` default changed to `""`; `database.py:bootstrap_super_admin()` refuses empty/`REPLACE_WITH`/short (<12 char) passwords on empty DB; `README.md` scrubbed. *(See **NEW-05**: `must_rotate_password` is advisory-only.)* |
| **SEC-03** | Ephemeral `JWT_SECRET_KEY` fallback | **Still vulnerable** | `config.py:29-31` still falls back silently to `secrets.token_urlsafe(48)` with no length/placeholder check or prod startup guard. |
| **SEC-04** | RBAC escalation & peer admin control | **Partially fixed** | Non-`super_admin` blocked from `custom_permissions`/`permissions`; `HQ_ADMIN` blocked from assigning `SUPER_ADMIN`/`ADMIN`/`AUDITOR`. **Still missing:** role-hierarchy check blocking `admin`/`hq_admin` from suspending/demoting/revoking `super_admin`; session revocation on role downgrade; `update_officer_role` status guard; permission allowlist validation for `super_admin`. *(See **NEW-02**.)* |
| **SEC-05** | OAuth email-linking & rejected login bypass | **Still vulnerable** | `security.py` is **0 lines changed**. `auth.py` still queries `WHERE external_auth_sub = ? OR email = ?` without link consent, still allows `rejected` officers to log in and receive JWTs, and still uses synchronous `tokeninfo` GET without `iss`/`azp`/`exp` verification. |
| **SEC-06** | JWT in `localStorage` & hand-rolled JWT flaws | **Still vulnerable** | `index.html` still stores `cia_token` in `localStorage` (lines 497, 542, 661, 682). No `HttpOnly` cookie or CSRF protection. `security.py` untouched (non-numeric `exp` → 500, no `typ`/`iss`/`aud`/`nbf`, `alg` checked after HMAC). |
| **SEC-07** | `X-Forwarded-For` spoofing & rate limiter | **Still vulnerable** | `rbac.py` `get_client_ip()` still trusts first `X-Forwarded-For` blindly. `main.py` auth limiter still uses unbounded in-memory dict keyed by `request.client.host` and counts `/me` & `/logout`. |
| **SEC-08** | Audit chain concurrency & anchoring | **Partially fixed** | **Improved:** `pg_advisory_xact_lock` prevents concurrent PG chain forks, and `normalize_audit_timestamp()` fixes `TIMESTAMPTZ` hashing. **Still missing:** HMAC-SHA256 key / external anchor, `seq` in hash payload, tail-truncation detection, auditing of `/audit-logs` reads. |
| **SEC-09** | Case isolation inconsistency | **Still vulnerable** | `investigations.py:list_investigations()` still filters only `WHERE owner_user_id = ?`, omitting `shared_with_json`, `investigations:read_department`, and `investigations:read_own` permission check. |
| **SEC-10** | Missing headers & minor hygiene | **Still vulnerable** | Still missing CSP/HSTS; `/docs` open in prod; `active_sessions` ignores `expires_at`; `reject` doesn't revoke pending sessions; `reactivate` requires no reason; `LIKE` wildcards unescaped; `.env` still never loaded. |

### 3.2 Newly Introduced Findings in PR #1

| ID | Severity | Area | Location | Detail |
| :--- | :---: | :--- | :--- | :--- |
| **NEW-01** | **Critical** | Expanded Stored XSS | `backend/app/static/index.html` | External OSINT outputs (titles, DNS TXT, worker JSON, WHOIS, summaries, error strings) rendered unescaped via `.innerHTML` directly inside admin/officer dashboards, exposing `localStorage` JWTs. |
| **NEW-02** | **High** | HQ ↔ Cell Isolation Bypass | `backend/app/routers/admin.py:360-368, 521-529` & `models.py:57-73` | `HQ_ADMIN` holds `admin:officers:approve`, `admin:officers:manage_roles`, and `admin:audit:read` / `admin:security:read` / `admin:exports:read`. `HQ_ADMIN` is blocked from granting `ADMIN`/`AUDITOR`/`SUPER_ADMIN`, **but can assign `CELL_ADMIN` to an officer for any Cyber Cell**, bypassing the HQ inspection approval gate! Also global audit/security/export logs are not cell-scoped. |
| **NEW-03** | **High** | Worker Replay-Cache Bypass | `workers/Dockerfile:21` & `workers/tool_worker.py:157-169` | `uvicorn` starts with **`--workers 2`**, while `_SEEN_NONCES` is an **in-process dict**. A replayed signed request within the 300s window succeeds if routed to the other worker process. Needs Redis/shared store or `--workers 1`. |
| **NEW-04** | **Medium** | SSRF Initial Hop & Header Leak | `backend/app/osint/base.py:224-247` | `safe_get_json()` skips DNS/IP validation on `hops == 0` (only validates redirects; `safe_get_text()` properly validates all hops). Also both `safe_get_json` and `safe_get_text` carry `base_headers` (which may include upstream API key headers) across cross-origin redirects. |
| **NEW-05** | **Medium** | Advisory-Only Password Rotation | `backend/app/rbac.py`, `backend/app/routers/auth.py` | `must_rotate_password` is stored in DB and exposed on `/auth/me` and `/system-test`, **never enforced** by `get_current_officer` or `require_approved_officer` to block access until rotated. |
| **NEW-06** | **Low** | Outdated Auth Doc | `docs/WORKER_DEPLOYMENT.md:15` | Documents HMAC input as `timestamp + "." + body`; actual worker verifies `timestamp + "." + nonce + "." + body`. |
| **NEW-07** | **Low** | Container / Render Config | `Dockerfile`, `render.yaml` | Main `Dockerfile` runs as `root` (no non-root user); `render.yaml` omits `WORKER_SHARED_SECRET`, `INTELOWL_*`, `OPENCTI_*`, `MISP_*`, and worker URLs. Also `ci.yml` still fails on `postcss@^10.4.47`. |

### 3.3 Cookie, CSRF, Suspension & PostgreSQL Isolation Summary

- **Cookie security & CSRF:** **Not implemented** in either `main` or PR #1 (`localStorage` bearer JWTs only).
- **Account suspension & session revocation:** **Working** in both `main` and PR #1 (`suspend` revokes all active sessions immediately; checked per request). **Gap:** `reject` and `role` downgrade still do not revoke sessions.
- **PostgreSQL tenant/case isolation:** **Application-layer only** (`WHERE cyber_cell_id = ?` / `WHERE owner_user_id = ?`). Zero PostgreSQL Row-Level Security (RLS) policies exist in migrations `001`–`006`.

---

## 4. Architecture Comparison & Recommendation

| Option | Pros | Cons | Verdict |
| :--- | :--- | :--- | :--- |
| **`main` only** | Tiny, easy to audit (7 tests) | Throws away ~16k lines of working dual-dialect PG, audit locking, SSRF pinning, OSINT adapters, PDF generator, and 58 passing tests | **Reject** (wastes proven work) |
| **Merge full PR #1** | Instant feature jump | Ships Critical Stored XSS (`NEW-01`), unresolved `SEC-03..10`, `HQ_ADMIN` isolation bypass (`NEW-02`), worker replay gap (`NEW-03`), broken CI, and 1,129-line monolithic `index.html` | **Reject** (unsafe) |
| **Selected changes from PR #1 (Recommended)** | Keeps high-value, well-tested foundations while gating out risky UI bloat & fixing P0 defects first | Requires disciplined cherry-pick / staged PRs | **Recommended** |

### What to Adopt vs. Hold Back / Rework

- **Adopt first (high value, low risk):**
  1. `backend/app/database.py` dual-dialect PostgreSQL layer + `migrations/002`–`004` (`schema_migrations`, `case_id_counters`, `must_rotate_password`).
  2. `backend/app/audit.py` (`pg_advisory_xact_lock` + `normalize_audit_timestamp`).
  3. `backend/app/config.py` strict empty bootstrap password + `POST /auth/rotate-password` (**with** route-level enforcement added).
  4. `backend/app/osint/` live adapters (`base.py`, `domain.py`, `email_intel.py`, `ip_intel.py`, `engine.py`, `quality.py`, `adapters_scaffold.py`) **after** stripping API headers on redirects in `base.py`.
  5. `backend/app/reporting/pdf_generator.py` (pure-Python PDF 1.4 generator).
  6. Core test suites (`test_audit_integrity.py` with `sys.path` fix, `test_pre_cutover_hardening.py`, `test_osint_quality_and_workflow.py`, `test_phase2_phase3.py`).
- **Hold back until security & frontend prerequisites land:**
  - `backend/app/static/index.html` (do **not** expand further — replace incrementally with React/Vite).
  - `org_governance.py` / `HQ_ADMIN` + `CELL_ADMIN` (`005`) until **NEW-02** is closed and PostgreSQL RLS or centralized cell-scope guards are in place.
  - `intel/` + `workers/` (`006`, `docker-compose.workers.yml`, `workers/tool_worker.py`) until **NEW-03** (worker nonce persistence / `--workers 1`) and `render.yaml` / dedicated host planning are ready.

---

## 5. Frontend Migration Strategy (`index.html` → React + TypeScript + Vite)

### 5.1 Design Principles
- **Zero backend contract breakage:** Preserve `/api/v1/*` paths and JSON schemas from `frontend/src/types/api.ts` (and PR #1's `OSINTFindingRecord` / `OSINTRunResponse`).
- **Eliminate `.innerHTML` XSS permanently:** React JSX auto-escapes rendered values; ban `dangerouslySetInnerHTML`.
- **Single deployable origin option:** FastAPI serves `frontend/dist/` in production (avoiding CORS complexity and enabling `SameSite=Strict` `HttpOnly` cookies); Vite dev server proxies `/api` → `http://localhost:8000` in development.

### 5.2 Target Directory Structure

```text
frontend/
├── index.html
├── vite.config.ts                # /api proxy to :8000; build outDir: dist
├── tailwind.config.js            # Dark-navy intelligence design tokens
├── postcss.config.js
└── src/
    ├── main.tsx
    ├── App.tsx                   # Route & role-gated shell
    ├── api/
    │   ├── client.ts             # fetch wrapper (credentials: "include", CSRF header, 401 handler)
    │   ├── auth.ts
    │   ├── investigations.ts
    │   ├── osint.ts
    │   └── admin.ts
    ├── types/api.ts              # Existing + extended contracts
    ├── components/               # Layout, OfficerIdBadge, StatusBadge, AuditChainBanner, DataTable
    └── pages/
        ├── LoginPage.tsx         # Email/password + Google OAuth button + Register tab
        ├── PendingPage.tsx       # Pending verification lock screen
        ├── RotatePasswordPage.tsx# Enforced rotation screen when must_rotate_password=true
        ├── DashboardPage.tsx     # Officer profile & quick stats
        ├── CasesPage.tsx         # List/create/share/close + Timeline/Graph/PDF export
        ├── OsintSearchPage.tsx   # Planner + live modules + findings verification
        └── admin/                # Overview/Approvals, Officers, Monitoring, Alerts, Exports, Audit, SystemTest
```

### 5.3 Incremental Migration Phases
1. **Scaffold & CI Fix:** Fix `postcss` to `^8.4.47`, add Vite/Tailwind/PostCSS configs, `index.html`, `src/main.tsx`, `src/api/client.ts`. Verify `npm install && npm run build && npm run typecheck`.
2. **Auth Slice:** `LoginPage`, `PendingPage`, `RotatePasswordPage`, `DashboardPage` wired to existing `/api/v1/auth/*` endpoints. Keep `backend/app/static/index.html` as fallback route until parity is reached.
3. **Investigations Slice:** `CasesPage` (list, create, detail, findings, verify, timeline, JSON/PDF export) preserving case-level access control and RBAC hiding/disabling.
4. **Admin Slice:** Approval queue, Officer management (including search, role update, suspend, reactivate, revoke sessions — closing gaps in `index.html`), Audit viewer + chain verifier, Monitoring/Alerts/Exports.
5. **OSINT & Governance Slices:** Live OSINT workspace, then HQ/Cell Governance & Intel Engine once P1/P2 backend tracks land.
6. **Cutover & Retire:** Configure FastAPI to serve `frontend/dist` at `/` (with strict CSP), run smoke tests against built assets, then delete `backend/app/static/index.html`.

---

## 6. Ordered P0 / P1 / P2 Implementation Plan

### Authentication & Session Design Evaluation (Before P0 Coding)

| Mechanism | Browser Security | CSRF Risk | Non-Browser API Client Support | Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| **`localStorage` Bearer JWT** (current) | Poor (XSS steals token) | None | Native | **Deprecate for browser** |
| **`HttpOnly; Secure; SameSite=Strict` Cookie + CSRF** | **Strong** (inaccessible to JS) | Mitigated via double-submit cookie (`cia_csrf` → `X-CSRF-Token`) | Requires cookie jar or opt-in header | **Primary for web UI** |
| **Dual-mode (`Cookie` for browsers, `Authorization: Bearer` for API/CLI)** | Strong for browsers; controlled for API clients | Enforce CSRF **only** when authenticating via cookie (not Bearer header) | Full backward compatibility with `tests/` & CLI | **Recommended transition** |

Additional session controls:
- Keep server-side `sessions` table lookup on every request (instant revocation on logout, suspend, reject, role downgrade, password rotation).
- Rotate session `jti` on password rotation and privilege changes; expire old sessions cleanly.
- Reject `account_status == 'rejected'` in both `/login` and `/oauth/google`.
- Verify Google OAuth ID tokens **locally via JWKS** (`cryptography` RS256, validating `iss`, `aud`, `azp`, `exp`, `email_verified`) and never auto-link to an existing `local` account by email alone.

### Prioritized Backlog

#### P0 — Security Hotfixes (First, Small Focused PR)
1. **Escape `static/index.html` immediately** (temporary bridge until React cutover) + add strict `Content-Security-Policy` & `HSTS` headers in `main.py` (`SEC-01`, `SEC-10`).
2. **Enforce secrets & bootstrap policy** (`SEC-02`, `SEC-03`, `NEW-05`): require strong `JWT_SECRET_KEY` (≥32 bytes, non-placeholder) when `APP_ENV != "development"`, require non-empty `BOOTSTRAP_SUPER_ADMIN_PASSWORD` (≥12 chars), and enforce `must_rotate_password` at `require_approved_officer` (allowing only `/auth/me`, `/auth/rotate-password`, `/auth/logout`).
3. **Harden RBAC** (`SEC-04`, `NEW-02`): validate permissions against `ALL_PERMISSIONS`, enforce strict role hierarchy (`admin`/`hq_admin` cannot touch `super_admin` or equal-rank admins; `hq_admin` cannot assign `cell_admin` to arbitrary cells), revoke active sessions on `reject` and role downgrade, block `update_officer_role` on `pending`/`rejected`.
4. **Harden Auth & Session** (`SEC-05`, `SEC-06`): block `rejected` logins, stop auto-linking Google email to existing `local` accounts, replace `tokeninfo` GET with cached Google JWKS RS256 verification, fix `decode_access_token` edge cases (`exp` type, `alg` pre-check, `typ`/`iss`/`aud`/`nbf`), add dual-mode `HttpOnly` cookie + CSRF support.
5. **Fix Rate Limiter & Client IP** (`SEC-07`): trusted proxy CIDR check before `X-Forwarded-For`, bound in-memory rate-limit dict (or Redis later), exclude `/auth/me` and `/auth/logout` from brute-force bucket, add per-account failed-login lockout.

#### P0 — CI & Build Fixes
1. Fix `frontend/package.json`: `"postcss": "^8.4.47"` (matches `autoprefixer` peer dep `^8.1.0`) and commit `package-lock.json`.
2. Add `backend/.env` loading (`python-dotenv` or explicit loader) and pin backend dependencies / migrate `httpx` → `httpx2` when compatible.
3. Add `sys.path` guard to `test_audit_integrity.py` (or set `pytest`/`unittest` working-directory cleanly) and upgrade GitHub Actions off deprecated Node.js 20 actions (`@v4`/`@v5` warnings).
4. Add a PostgreSQL 15 **service container** to `.github/workflows/ci.yml` so the 9 live-PG tests actually execute in CI!

#### P1 — React / Vite Frontend Migration
1. Execute Steps 1–4 & 6 from Section 5 (Vite scaffold → Auth slice → Cases slice → Admin slice → cutover), wired to `HttpOnly` cookie + CSRF API client.

#### P1 — Database Architecture & PostgreSQL Readiness
1. Cherry-pick PR #1's dual-dialect `database.py` + `audit.py` + migrations `002`–`004` (`schema_migrations`, `case_id_counters`, `must_rotate_password`).
2. Add connection pooling (`psycopg_pool`) instead of opening a fresh TCP connection per request in `_open_postgres()`.
3. Fix `list_investigations()` (`shared_with_json`, `investigations:read_department`, `investigations:read_own`) and add case update/share/close endpoints (`SEC-09`).
4. Add HMAC-SHA256 signing key + external hash-checkpoint export + `seq` inclusion + audit-read logging (`SEC-08`).
5. Add **PostgreSQL Row-Level Security (RLS)** policies for `cyber_cell_id` & case ownership before onboarding multi-cell tenants (`005`).
6. Harden main `Dockerfile` to run as non-root user and update `render.yaml` with complete env var schema.

#### P2 — OSINT Adapter Foundation
1. Cherry-pick PR #1's `backend/app/osint/` + `reporting/pdf_generator.py` + `routers/osint.py` (after fixing `NEW-04`: pin initial IP on `safe_get_json` where appropriate and **strip auth/API-key headers on cross-origin redirects**).
2. Add `phonenumbers` library for real E.164 carrier/line-type/region intelligence (upgrading PR #1's regex-only `COUNTRY_PREFIX_MAP`).
3. Harden worker deployment before enabling `backend/app/intel/` (`006`): set `--workers 1` or Redis-backed nonce cache (**NEW-03**), fix `docs/WORKER_DEPLOYMENT.md` HMAC spec (**NEW-06**), keep `ACTIVE_ASSESSMENT_ENABLED=false` by default.

---

## 7. OSINT Implementation Status (PR #1 Line-Verified)

| # | Domain | Status in PR #1 | Real Live Implementation | Placeholder / Key-Gated / Missing |
| :-: | :--- | :---: | :--- | :--- |
| 1 | **Username Intel** | **Live (partial)** | `UsernameOSINTAdapter`: queries **GitHub Public Users API** and **GitLab Public Users API** (zero key). | Only 2 platforms; no broader curated platform coverage. |
| 2 | **Email Intel** | **Live (partial)** | `EmailOSINTAdapter`: RFC syntax, disposable domain list, DNS-over-HTTPS (`dns.google`) for **MX, SPF, DKIM (5 selectors), DMARC**. | **HIBP** returns `not_configured` without `HIBP_API_KEY`; no Gravatar check. |
| 3 | **Phone Intel** | **Local validator only** | `PhoneOSINTAdapter`: E.164 regex + small `COUNTRY_PREFIX_MAP` (+91 India mobile heuristic). | **No `phonenumbers` library**; carrier/scam-reference lookup returns `not_configured` ("ready_for_provider_key"). |
| 4 | **Domain Intel** | **Live** | `DomainOSINTAdapter`: **RDAP** (`rdap.org/domain/...`), **DoH** (`dns.google/resolve`), **Certificate Transparency** (`crt.sh`). | No URLhaus feed; optional VT/OTX in Threat module. |
| 5 | **IP & ASN Intel** | **Live** | `IPOSINTAdapter`: private/loopback/reserved blocking, **ipwho.is** (approx geo/ASN), **RDAP** (`rdap.org/ip/...`), **DoH PTR** reverse DNS. | **AbuseIPDB** returns `not_configured` without `ABUSEIPDB_API_KEY`. |
| 6 | **Public Web Intel** | **Live (partial)** | `WebOSINTAdapter`: SSRF-hardened pinned-IP HTTP GET (`safe_get_text`, max 64 KB, ≤3 redirects) extracting headers/title/metadata. | **Google CSE** search returns `not_configured` without `GOOGLE_CSE_API_KEY` & `GOOGLE_CSE_CX`. |
| 6b | **Social Media Intel** | **Parser/stub only** | `SocialOSINTAdapter`: local URL parser mapping host to known platform & extracting path segment handle. | Platform metadata returns `not_configured` (no live API calls). |
| 6c | **Threat Intel (VT/OTX + P0)** | **Key/host-gated** | Real REST/GraphQL client code for **VirusTotal**, **AlienVault OTX**, **IntelOwl**, **OpenCTI**, **MISP**. | All return `not_configured` unless server keys / self-hosted instances exist; **not exercised live** in PR #1. |
| 6d | **P1 Recon Workers** | **Host-gated** | `workers/tool_worker.py` (`shell=False`, HMAC+nonce) + adapters for **Subfinder**, **BBOT**, **Nuclei** (policy-locked, disabled by default). | Requires dedicated Linux worker host + binaries installed (Dockerfile does **not** install Subfinder/BBOT/Nuclei binaries!). |
| 7 | **Evidence Vault & Reports** | **Partial (implemented)** | Per-finding `evidence_sha256`, dedup, contradiction detection, finding verification, timeline, entity graph + STIX 2.1 export, **pure-Python PDF 1.4 generator**, `export_logs`. | No external object/WORM storage vault, no raw binary artifact preservation, no cryptographic signature / BSA 2023 Sec. 63 certificate template. |

---

## 8. Risks & Unresolved Decisions

### Key Risks
1. **Merge risk:** Merging PR #1 directly puts 16,903 new lines into `main` with active Stored XSS (`NEW-01`), broken CI, and unverified live-PG/P0/P1 paths.
2. **Scope creep / binary gap:** `workers/Dockerfile` installs Python/FastAPI/Uvicorn/curl/unzip **only** — it does **not** actually install `subfinder`, `bbot`, or `nuclei` binaries, so worker containers cannot run scans without a follow-up Dockerfile build stage.
3. **Operational risk on Render Free Tier:** Free web services spin down after 15 min idle (~60s cold start), have no persistent disk, and in-memory rate limits/nonces reset on every restart.
4. **PostgreSQL connection exhaustion:** `_open_postgres()` creates a new connection on every `with db.connection()` block without pooling — fine for low staging traffic, risky under concurrent load.

### Unresolved Decisions Required Before Editing
1. **Baseline approval:** Approve using **`main` + staged cherry-picks from PR #1** (Section 4) rather than merging PR #1 wholesale?
2. **Auth mode:** Approve **dual-mode `HttpOnly; Secure; SameSite=Strict` cookies + CSRF for browser** while keeping **`Authorization: Bearer` for CLI/tests**?
3. **HQ/Cell governance timing:** Should `org_governance.py` (`HQ_ADMIN` / `CELL_ADMIN` / `005`) wait until **P1** (after fixing `NEW-02` and adding PostgreSQL RLS), or do you need multi-cell RBAC in the first staging milestone?
4. **Deliverable location:** Should I copy this approved report into `docs/phase_0_2_pr_comparative_audit.md` as the first commit of the P0 branch?
5. **Draft PR #1 disposition:** Leave Draft PR #1 open as a reference while landing P0–P2 in small, CI-green PRs against `main`?
