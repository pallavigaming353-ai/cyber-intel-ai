# P2 Test Results Summary

> Executed on branch `feature/p2-osint-engine` against isolated Python 3.12 venv, Node 22 / Vite 5.4.21, disposable `postgres:15-alpine` container, and Playwright Chromium.

## Backend Test Suite (`33 / 33` Passed — 0 Failed, 0 Errors, 0 Skipped with PG15 + Live Flag)

| Suite | Count | Result | Notes |
|---|---:|---|---|
| `tests/test_phase1.py` (SQLite) | 7 | PASS | Health, pending/OAuth gating, Officer ID immutability, RBAC, session revocation, audit chain |
| `tests/test_p0_security.py` (SQLite + live PG15 `test_14`) | 14 | PASS | CSP, secrets, rotation, RBAC hierarchy, JWKS, CSRF/cookie, SSRF, replay, live PG15 case isolation |
| `tests/test_postgres_integration.py` (live PG15) | 6 | PASS | Migrations 001+002, checksum mismatch, pool ping, rollback, concurrent IDs, audit lock, nonce replay |
| `tests/test_p2_osint.py` (unit + E2E SQLite + live OSINT + live PG15) | 6 | PASS | Validators, tool allowlist, mocked providers/key gating, full E2E workflow + tamper `409` + cross-case `403`, live public sources, PG15 migration `003` + concurrent `CIA-RUN`/`CIA-EV` IDs |

## Live Public-Source Probe Results
- **OK (real public responses):** `domain_rdap`, `domain_dns`, `username_gitlab`, `email_dns_auth`, `ip_rdap`, `ip_ipwho`, `web_wayback`, `web_urlscan`, `phone_libphonenumber` (offline library).
- **Handled cleanly (`no_data` / transient 502):** `domain_ct` (`crt.sh` returned HTTP 502 during initial probe and `no_data` on subsequent probe; orchestrator marks run `partial` cleanly).
- **SSRF-blocked in sandbox only:** `username_github` (`api.github.com` resolved to `192.168.0.6` by the VM proxy; SSRF guard intentionally preserved).
- **Key-gated (`not_configured` when unset; mock-tested):** `email_hibp`, `ip_ipinfo`, `ip_abuseipdb`, `threat_virustotal`, `ip_greynoise`, `web_google_cse`.
- **CLI adapters (`tool_missing` when binary absent; allowlist tested):** `domain_subfinder`, `domain_dnsx`, `domain_amass`, `username_maigret`, `username_sherlock`, `email_theharvester`.

## Frontend Verification
- `npm run typecheck` (`tsc --noEmit`): **PASS**
- `npm run build` (`vite build`): **PASS** (`1.94s`, `dist/assets/index-CK1bV5p4.js` `231.85 kB`)
- Unsafe-pattern grep (`dangerouslySetInnerHTML|innerHTML|localStorage|sessionStorage|onclick=`): **PASS (0 matches)**

## Playwright Chromium End-to-End Verification (`frontend/dist` + FastAPI + PG15 + Live RDAP/DNS)
All 10 interactive checks **PASSED** (0 page errors; only expected pre-login `GET /api/v1/auth/me` 401):
1. Login sets `HttpOnly` `cia_session` cookie; `localStorage.length === 0` and `sessionStorage.length === 0`.
2. `OSINT Providers & Tools` renders live registry & allowlisted CLI tools.
3. Case created and `CaseWorkspacePage` opened.
4. `Preview Plan` + live `domain_rdap` & `domain_dns` execution from React UI.
5. Explicit `[MOCK TEST]` run executed and visibly labeled `mock`.
6. Observation Source & Confidence Inspector modal opened and analyst verification saved.
7. Evidence Vault SHA-256 verification (`intact`) and manual public text artifact upload.
8. Interactive SVG Entity Graph rendered and node clicked (verified `pointerEvents="none"` fix on `<text>` labels).
9. Chronological Timeline tab rendered.
10. JSON (`integrity_sha256`) and PDF (`%PDF-1.4`) reports downloaded (`200 OK`) via authenticated session cookies.
