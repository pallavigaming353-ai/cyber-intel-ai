-- ==============================================================================
-- CYBER INTEL AI — Migration 004: Annual Case ID Counter Table
-- Ensures PostgreSQL parity with SQLite for atomic year-based Case ID generation
-- (CIA-CASE-YYYY-NNNNNN).
-- ==============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS case_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

COMMIT;
