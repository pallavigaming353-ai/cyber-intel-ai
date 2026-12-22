-- ==============================================================================
-- CYBER INTEL AI — Migration 002: P0 Security Hardening (Non-Destructive)
-- Adds:
--   1. officers.must_rotate_password for mandatory bootstrap credential rotation
--   2. case_id_counters + atomic generate_next_case_id() (parity with SQLite)
--   3. login_attempts table for persistent failed-login lockout
--   4. request_nonces table for distributed worker HMAC replay protection
-- NOTE: Multi-cell org_governance (005) and intel workers (006) are deferred.
-- ==============================================================================

BEGIN;

ALTER TABLE officers
    ADD COLUMN IF NOT EXISTS must_rotate_password BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS case_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE OR REPLACE FUNCTION generate_next_case_id(p_prefix TEXT DEFAULT 'CIA-CASE')
RETURNS TEXT AS $$
DECLARE
    v_year INTEGER := EXTRACT(YEAR FROM NOW())::INTEGER;
    v_seq INTEGER;
BEGIN
    INSERT INTO case_id_counters (year, last_seq)
    VALUES (v_year, 1)
    ON CONFLICT (year) DO UPDATE
        SET last_seq = case_id_counters.last_seq + 1
    RETURNING last_seq INTO v_seq;

    RETURN FORMAT('%s-%s-%s', p_prefix, v_year, LPAD(v_seq::TEXT, 6, '0'));
END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS login_attempts (
    email TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    last_failed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS request_nonces (
    nonce TEXT PRIMARY KEY,
    scope TEXT NOT NULL DEFAULT 'worker',
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_request_nonces_expires_at ON request_nonces(expires_at);

COMMIT;
