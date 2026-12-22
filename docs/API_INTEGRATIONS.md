# P2 API & External Provider Integrations

All routes are mounted under `/api/v1` and require authentication (`HttpOnly` cookie + `X-CSRF-Token` for browsers, or `Authorization: Bearer` for CLI/tests). Every case-scoped endpoint enforces `_load_authorized_case` and emits `security_alert` audit events on cross-case denial (`403`).

## Backend API Endpoints

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/osint/providers` | Approved officer | Live health/status of all 25 providers and 6 allowlisted CLI tools (no secrets returned) |
| `POST` | `/api/v1/osint/plan` | `osint:run` | Validate/normalize target identifier and preview selected providers |
| `POST` | `/api/v1/investigations/{case_id}/osint/runs` | `osint:run` | Execute concurrent multi-provider run (`use_mock=false` default) |
| `GET` | `/api/v1/investigations/{case_id}/osint/runs` | Approved + case access | List investigation runs |
| `GET` | `/api/v1/investigations/{case_id}/osint/runs/{run_id}` | Approved + case access | Run detail, provider executions, and observations |
| `POST` | `/api/v1/investigations/{case_id}/osint/runs/{run_id}/cancel` | `osint:run` + case access | Request cancellation |
| `POST` | `/api/v1/investigations/{case_id}/osint/runs/{run_id}/retry` | `osint:run` + case access | Re-run target and provider list |
| `GET` | `/api/v1/investigations/{case_id}/observations` | Approved + case access | List normalized observations |
| `PATCH` | `/api/v1/investigations/{case_id}/observations/{obs_id}/verify` | `evidence:manage` + case access | Analyst verification (`verified` / `rejected` / `unverified`) |
| `GET` | `/api/v1/investigations/{case_id}/evidence` | Approved + case access | List Evidence Vault metadata |
| `POST` | `/api/v1/investigations/{case_id}/evidence` | `evidence:manage` + case access | Store public text evidence artifact (SHA-256 + duplicate detection) |
| `GET` | `/api/v1/investigations/{case_id}/evidence/{ev_id}/verify` | Approved + case access | Re-hash blob on disk and report `intact` |
| `GET` | `/api/v1/investigations/{case_id}/evidence/{ev_id}/download` | Approved + case access | Download verified artifact (`409` on hash mismatch) |
| `GET` | `/api/v1/investigations/{case_id}/graph` | Approved + case access | Entity relationship graph + attribution disclaimer |
| `GET` | `/api/v1/investigations/{case_id}/timeline` | Approved + case access | Chronological investigation timeline |
| `GET` | `/api/v1/investigations/{case_id}/reports/json` | `reports:export` + case access | Evidence-linked JSON export (`X-Report-SHA256`) |
| `GET` | `/api/v1/investigations/{case_id}/reports/pdf` | `reports:export` + case access | Pure-Python PDF 1.4 export (`X-Report-SHA256`) |

## Outbound Safety Layer
All HTTP provider calls route through `app.security_net.safe_get_json()` / `safe_outbound_get()`:
- Pins DNS IP on **hop 0 and every redirect hop**.
- Blocks private, loopback, link-local, multicast, reserved, unspecified, and IPv4-mapped IPv6 targets.
- Strips credential/API-key headers on cross-origin redirects.
- Classifies outcomes cleanly (`ok`, `not_found`, `rate_limited`, `auth_error`, `ssrf_blocked`, `unavailable`, `invalid_json`).
