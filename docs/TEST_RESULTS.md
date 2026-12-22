# P2 Test Results Summary

> Executed on branch `feature/p2-osint-engine` against isolated Python 3.12 venv, Node 22 / Vite 5.4.21, disposable `postgres:15-alpine` container, and Playwright Chromium.

## Backend Test Suite (`35 / 35` Passed — 0 Failed, 0 Errors, 0 Skipped with PG15 + Live Flag)

| Suite | Count | Result | Notes |
|---|---:|---|---|
| `tests/test_phase1.py` (SQLite) | 7 | PASS | Health, pending/OAuth gating, Officer ID immutability, RBAC, session revocation, audit chain |
| `tests/test_p0_security.py` (SQLite + live PG15 `test_14`) | 14 | PASS | CSP, secrets, rotation, RBAC hierarchy, JWKS, CSRF/cookie, SSRF, replay, live PG15 case isolation |
| `tests/test_postgres_integration.py` (live PG15) | 6 | PASS | Migrations 001+002, checksum mismatch, pool ping, rollback, concurrent IDs, audit lock, nonce replay |
| `tests/test_p2_osint.py` (unit + E2E SQLite + failure states + live OSINT + live PG15) | 8 | PASS | Validators, tool allowlist, mocked providers/key gating, full E2E workflow + tamper `409` + full GET/POST/PATCH cross-case `403` + `>=15` `security_alert` logs, timeout/unavailable/partial/`not_configured`/failed states, live public sources, PG15 migration `003` install/idempotency/tx-rollback/manual-rollback/re-apply + concurrent `CIA-RUN`/`CIA-EV` IDs |

## Live Public-Source Probe & Test Results
- **OK (real public responses):** `domain_rdap`, `domain_dns`, `username_gitlab`, `email_dns_auth`, `ip_rdap`, `ip_ipwho`, `web_wayback`, `web_urlscan`, `phone_libphonenumber` (offline library).
- **Handled cleanly (`no_data` / transient 502):** `domain_ct` (`crt.sh` returned HTTP 502 on initial probe and `no_data` on subsequent probe; orchestrator records partial results cleanly).
- **SSRF-blocked in sandbox VM only:** `username_github` (`api.github.com` resolved to `192.168.0.6` by the VM proxy; SSRF guard intentionally left strict). Mock-tested for 200/404/429.
- **Key-gated (`not_configured` when unset; mock-tested):** `email_hibp`, `ip_ipinfo`, `ip_abuseipdb`, `threat_virustotal`, `ip_greynoise`, `web_google_cse`.
- **CLI adapters (`tool_missing` when binary absent; allowlist-tested):** `domain_subfinder`, `domain_dnsx`, `domain_amass`, `username_maigret`, `username_sherlock`, `email_theharvester`.
- **Mock-only explicit test provider:** `mock_offline_test` (disabled by default; requires `use_mock=true`; tagged `source_type="mock"` / `data_status="mock"`).

## Frontend Verification
- `npm run typecheck` (`tsc --noEmit`): **PASS**
- `npm run build` (`vite build`): **PASS** (`1.32s`, `dist/assets/index-Uj_tUchd.js` `233.07 kB`)
- Unsafe-pattern grep (`dangerouslySetInnerHTML|innerHTML|localStorage|sessionStorage|onclick=`): **PASS (0 matches)**

## Playwright Chromium End-to-End Verification (`frontend/dist` + FastAPI + PG15 + Live RDAP/DNS)
All **7 / 7** workflow checks **PASSED** (`0` post-login console errors, `0` page errors):
1. Login sets `HttpOnly` `cia_session` cookie; `localStorage.length === 0` and `sessionStorage.length === 0`.
2. Navigated away and reopened an **existing** case workspace via `Workspace` button (`?view=workspace&case=CIA-CASE-...`).
3. Executed live `domain_rdap` + `domain_dns` + key-gated `threat_virustotal` → verified `ok`, `ok`, `not_configured` and overall run status `partial`.
4. Inspected normalized observation provenance (`Source Reference`, `Evidence SHA-256`) and saved analyst verification (`verified`).
5. Verified auto-stored Evidence Vault snapshot (`osint_snapshot.json`) SHA-256 integrity (`intact`).
6. Executed **hard `page.reload()`** on `?view=workspace&case=...` → exact workspace URL preserved, zero web storage used, persisted runs, `verified` badge, Evidence Vault snapshot, interactive SVG Entity Graph (node clickable), and Timeline all reloaded from PostgreSQL 15.
7. Downloaded JSON (`integrity_sha256`) and PDF (`%PDF-1.4`) reports (`200 OK`) after reload.
