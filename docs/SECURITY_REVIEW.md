# Security Review — P0 + P1 (`feature/p1-frontend-postgres`)

## Verified Security Controls

| Control | Implementation | Evidence |
| :--- | :--- | :--- |
| Stored XSS defense | React JSX auto-escaping + zero `dangerouslySetInnerHTML`/`innerHTML`/`onclick=`; fallback `static/app.js` escapes all dynamic values via `escapeHtml()` | `grep` clean; `test_01_csp_headers_and_no_inline_scripts_or_localstorage` |
| Strict CSP & HTTP headers | `script-src 'self'`, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Permissions-Policy`, `Cache-Control: no-store`, `HSTS` (non-dev/HTTPS) | Unit + live server smoke check |
| Browser cookie & CSRF | `HttpOnly`, `SameSite=Lax` (`Secure` in staging/prod) `cia_session` cookie + double-submit `cia_csrf` / `X-CSRF-Token` + strict `Origin`/`Referer` validation; zero `localStorage` tokens | `test_08_cookie_csrf_origin_and_bearer_dual_mode` + Playwright E2E |
| CLI Bearer compatibility | `Authorization: Bearer` works without cookie/CSRF; malformed `Authorization` header never falls back to cookies | `test_08` |
| Google OAuth verification | Local RS256 JWKS verification (`iss`, `aud`, `azp`, `exp`, `iat`, `sub`, `email_verified`); email auto-linking onto local accounts blocked (`409`) | `test_07_google_jwks_verification_and_no_email_autolink` |
| Credential & secret policy | No hardcoded Super Admin password; empty-DB bootstrap rejects empty/`<12`/placeholder passwords; mandatory rotation enforced (`must_rotate_password`); non-dev envs reject missing/weak `JWT_SECRET_KEY` and wildcard CORS | `test_02`, `test_03`, `test_04` |
| RBAC hierarchy & session security | `ROLE_RANK` blocks peer/upward actions; `ALL_PERMISSIONS` allowlist; custom perms restricted to `super_admin`; session revocation on suspend, reject, role change, and password rotation; login lockout | `test_05`, `test_06` |
| Audit log integrity | Append-only DB triggers (SQLite + PG15), `pg_advisory_xact_lock` serialization, `TIMESTAMPTZ` normalization, seq-gap detection, optional head HMAC, audit-read logging | `test_07` (P1), `test_13`, PG15 `test_05` |
| Case & officer isolation | List/detail parity for `owner`, `shared_with`, department (`senior_officer`), and `read_all`; owner-gated update/share | `test_10`, PG15 `test_14` |
| SSRF & header leak guard | `security_net.py` pins DNS IPs on hop 0 + redirects, blocks private/loopback/link-local/CGNAT/metadata/IPv4-mapped IPv6, strips credential headers on cross-origin redirects | `test_11_ssrf_initial_hop_redirects_and_header_leakage` |
| Distributed replay guard | Atomic DB `request_nonces` table (`PRIMARY KEY`) blocks replays across multiple OS processes and concurrent PG threads | `test_12`, PG15 `test_06` |
| Non-root container | Multi-stage Dockerfile builds `frontend/dist` and runs FastAPI as `uid=999(cia)` | Docker build & `id` check |

## Remaining Risks & Recommendations

1. **PostgreSQL Row-Level Security (RLS):** Isolation is currently enforced at the application layer. Add PostgreSQL RLS policies before enabling multi-cell tenant governance (`005`).
2. **External audit anchoring:** Optional `AUDIT_HMAC_KEY` signs the chain head, but periodic export to immutable/WORM external storage is recommended before production court-evidence reliance.
3. **In-memory auth rate limiter:** Per-IP sliding-window limiter resets on restart and is per-process. Move to Redis/DB when scaling horizontally.
4. **Google OAuth UI button:** Backend RS256 JWKS endpoint is tested; add Google Sign-In button in `AuthPage.tsx` once `GOOGLE_OAUTH_CLIENT_ID` is provisioned.
5. **Migration `httpx` → `httpx2`:** `starlette` emits a deprecation warning for `httpx` with `TestClient`. Track upstream compatibility before removing `httpx`.
