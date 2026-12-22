# CI & Test Results — P1a + P1b (`feature/p1-frontend-postgres`)

## Local Verification Summary

| Suite | Command / Environment | Passed | Failed | Skipped | Duration |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Backend SQLite (`test_phase1.py` + `test_p0_security.py` tests 1–13) | Isolated Python 3.12 venv | 20 | 0 | 0 | — |
| Backend Live PostgreSQL 15 (`test_postgres_integration.py` + `test_14_postgres_case_isolation_live`) | `postgres:15-alpine` container (`127.0.0.1:54329`) | 7 | 0 | 0 | — |
| **Combined Backend Total** | `python -m unittest discover -s tests -p "test_*.py" -v` | **27** | **0** | **0** | **9.795s** |
| Frontend Typecheck | `npm run typecheck` (`tsc --noEmit`) | PASS | 0 | 0 | — |
| Frontend Production Build | `npm run build` (`vite build`) | PASS | 0 | 0 | 1.32s |
| Frontend Static Security Check | `grep` (`dangerouslySetInnerHTML`, `innerHTML`, `localStorage`, `sessionStorage`, `onclick=`) | PASS (0 hits) | 0 | 0 | — |
| End-to-End Browser Test | Playwright Chromium vs. FastAPI serving `frontend/dist` + live PG15 | PASS | 0 | 0 | — |
| Multi-Stage Docker Container | `docker build` + non-root `id` (`uid=999(cia)`) + `frontend/dist/index.html` check | PASS | 0 | 0 | — |

## Failures Encountered & Resolved

1. **ES2020 TypeScript error:** `replaceAll` is unavailable under `target: "ES2020"` in `AppLayout.tsx` and `DashboardPage.tsx` — replaced with `.replace(/_/g, " ")`.
2. **Pre-existing P0 note:** `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead` remains a non-failing upstream warning.

## GitHub Actions CI Jobs (`.github/workflows/ci.yml`)

- `backend-tests`: SQLite unit & security suite (Python 3.11)
- `postgres-integration-tests`: `postgres:15-alpine` service container, readiness check, applies migrations `001` + `002`, executes `tests.test_postgres_integration` and `test_14_postgres_case_isolation_live`
- `frontend-build`: Node 22, `npm ci`, `npm run typecheck`, `npm run build`, unsafe-pattern grep
- `container-check`: Multi-stage Docker build, verifies non-root UID != 0 and `/app/frontend/dist/index.html`

> **Blocker Note:** `security/p0-hardening` (`24cd778`) has not yet been merged into `main` (`86fdff3`). `feature/p1-frontend-postgres` was branched from `security/p0-hardening` to preserve all P0 security fixes without modifying `main`.
