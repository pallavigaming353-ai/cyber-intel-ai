# P1b — Dual-Dialect PostgreSQL Runtime

> **Branch:** `feature/p1-frontend-postgres`
> **Dependencies Added:** `psycopg[binary]>=3.2.0`, `psycopg-pool>=3.2.0`

## Selective Adoption from Draft PR #1

Instead of merging Draft PR #1 wholesale, only reviewed database primitives were implemented on top of the P0-hardened codebase:

- **Adopted concepts:** `translate_qmark_to_pyformat()`, `_strip_outer_transaction()`, `schema_migrations` SHA-256 checksum tracking, and `pg_advisory_xact_lock` serialization for both schema migrations and audit-chain appends.
- **Improved beyond PR #1:**
  - Replaced per-request `psycopg.connect()` with **`psycopg_pool.ConnectionPool`** (`min_size=1, max_size=10, timeout=10.0`) and explicit pool shutdown via FastAPI `lifespan` (`db.close()`).
  - Escaped literal `%` characters in `translate_qmark_to_pyformat()` whenever parameters are passed so `LIKE` patterns work safely under `psycopg`.
  - Added `db.bool_val()` helper to eliminate SQLite `0/1` vs. PostgreSQL `BOOLEAN` mismatches in `auth.py` and `database.py`.
  - Added `datetime` normalization for PostgreSQL `TIMESTAMPTZ` values in `login_attempts.locked_until`, `sessions.expires_at`, and `audit_logs.timestamp`.
  - Kept `org_governance.py` (`005`) and `intel/` workers (`006`) **deferred**.

## Health Diagnostics

`GET /api/v1/health` executes `db.ping()` and reports:

```json
{
  "status": "ok",
  "service": "CYBER INTEL AI",
  "phase": "1-p1-frontend-postgres",
  "database_dialect": "postgresql",
  "database_ok": true
}
```

Database URLs, usernames, passwords, and connection strings are never included in health responses or error messages.

## Verified PostgreSQL 15 Capabilities

Tested against live `postgres:15-alpine` container (`backend/tests/test_postgres_integration.py` + `test_14_postgres_case_isolation_live`):

1. Migration execution (`001` + `002`), idempotent re-run, and SHA-256 checksum mismatch abort.
2. Connection pooling (`psycopg_pool`) and `db.ping()` diagnostics.
3. Foreign keys, unique constraints, immutable `officer_id` trigger, and append-only `audit_logs` triggers.
4. Transaction rollback leaving zero partial writes on constraint failure.
5. Concurrent multi-thread `generate_next_officer_id()` and `generate_next_case_id()` (24x each, zero collisions).
6. Concurrent multi-thread `record_audit_event()` (30x) producing an unbroken SHA-256 hash chain with zero sequence gaps.
7. Concurrent distributed nonce replay rejection (`1 accepted / 5 rejected`).
8. Full FastAPI + PostgreSQL 15 case & officer isolation (`owner`, `shared_with`, department, `read_all`).
