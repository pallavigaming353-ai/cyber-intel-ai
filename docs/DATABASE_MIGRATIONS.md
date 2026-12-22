# Database Migrations Log

Migrations live in `backend/migrations/` and are tracked on PostgreSQL via `schema_migrations (filename PK, sha256, applied_at TIMESTAMPTZ)` under a transaction-scoped advisory lock (`SCHEMA_MIGRATION_ADVISORY_LOCK_KEY = 682745190312456101`).

> **Rule:** Never edit a migration file after it has been applied to any shared database. `Database._apply_postgres_migrations()` aborts startup with `RuntimeError` if an applied file's SHA-256 checksum changes.

| File | Scope | Status | Non-Destructive? |
| :--- | :--- | :---: | :---: |
| `001_phase1_foundation.sql` | `officer_id_counters`, `officers`, `sessions`, `audit_logs`, `investigations`, immutable `officer_id` trigger, append-only `audit_logs` triggers, `generate_next_officer_id()` | Applied & verified on PG15 | Yes |
| `002_p0_security_hardening.sql` | `officers.must_rotate_password`, `case_id_counters`, `generate_next_case_id()`, `login_attempts`, `request_nonces` | Applied & verified on PG15 | Yes |

## Schema Parity Resolution (From Phase 0.1 Audit)

In `main @ 86fdff3`, SQLite created `case_id_counters` and `generate_next_case_id()`, whereas PostgreSQL migration `001_phase1_foundation.sql` omitted both. This gap was resolved **non-destructively** in `002_p0_security_hardening.sql` without modifying `001_phase1_foundation.sql`.

## Deferred Migrations

- Multi-cell HQ/Cyber Cell governance (`005` in Draft PR #1) — deferred to P3+ pending PostgreSQL RLS design.
- Advanced intelligence engine / knowledge graph (`006` in Draft PR #1) — deferred to P3+ pending worker binary packaging and Redis/DB nonce wiring.

## Migration 003 (`003_osint_intelligence_engine.sql`) — PostgreSQL 15 Verification
- **Clean install:** Applies `run_id_counters`, `evidence_id_counters`, `generate_next_prefixed_id()`, `osint_runs`, `provider_executions`, `osint_observations`, `evidence_artifacts`, `intel_entities`, `intel_relationships`, `timeline_events`, and `case_reports`.
- **Repeat execution (idempotent):** Second `init_schema()` call returns `[]` with zero errors.
- **Transaction rollback:** Mid-transaction exception rolls back all writes (`run_id_counters` row count `0`).
- **Manual rollback script:** `backend/migrations/rollback/003_osint_intelligence_engine_down.sql` (never auto-executed) drops only P2 tables/function and removes `003` from `schema_migrations`, leaving P0/P1 tables (`investigations`, `officers`, `audit_logs`, etc.) intact. Re-running `init_schema()` cleanly re-applies `003`.
