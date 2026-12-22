-- ==============================================================================
-- CYBER INTEL AI — Manual Rollback Script for Migration 003 (P2 OSINT Engine)
-- WARNING: Destructive — drops P2 OSINT & Evidence Vault tables ONLY.
-- Leaves core Phase 1 / P0 tables (officers, sessions, investigations,
-- audit_logs, request_nonces, schema_migrations) completely intact.
-- Run manually ONLY during a controlled rollback; never auto-executed.
-- ==============================================================================

BEGIN;

DROP TABLE IF EXISTS case_reports CASCADE;
DROP TABLE IF EXISTS timeline_events CASCADE;
DROP TABLE IF EXISTS intel_relationships CASCADE;
DROP TABLE IF EXISTS intel_entities CASCADE;
DROP TABLE IF EXISTS evidence_artifacts CASCADE;
DROP TABLE IF EXISTS osint_observations CASCADE;
DROP TABLE IF EXISTS provider_executions CASCADE;
DROP TABLE IF EXISTS osint_runs CASCADE;
DROP FUNCTION IF EXISTS generate_next_prefixed_id(TEXT, TEXT);
DROP TABLE IF EXISTS evidence_id_counters;
DROP TABLE IF EXISTS run_id_counters;
DELETE FROM schema_migrations WHERE filename = '003_osint_intelligence_engine.sql';

COMMIT;
