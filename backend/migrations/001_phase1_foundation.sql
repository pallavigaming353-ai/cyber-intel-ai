-- ==============================================================================
-- CYBER INTEL AI — Phase 1 Production PostgreSQL Migration
-- Enforces:
--   1. Collision-resistant, immutable Unique Officer IDs (CIA-OFF-YYYY-NNNNNN)
--   2. Strict RBAC roles & admin approval workflow
--   3. Server-side revocable sessions
--   4. Append-only, SHA-256 hash-chained tamper-evident audit logs
--   5. Case-level access control foundation
-- ==============================================================================

BEGIN;

-- 1. Atomic annual counter table for Officer ID generation
CREATE TABLE IF NOT EXISTS officer_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

-- 2. Officers table
CREATE TABLE IF NOT EXISTS officers (
    id TEXT PRIMARY KEY,
    officer_id TEXT UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone TEXT,
    phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash TEXT,
    auth_provider TEXT NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'google', 'supabase')),
    external_auth_sub TEXT UNIQUE,
    role TEXT NOT NULL DEFAULT 'investigating_officer' CHECK (
        role IN ('super_admin', 'admin', 'senior_officer', 'investigating_officer', 'auditor')
    ),
    department TEXT NOT NULL DEFAULT 'Unassigned',
    designation TEXT NOT NULL DEFAULT 'Officer',
    jurisdiction TEXT NOT NULL DEFAULT 'Unassigned',
    permissions_json TEXT NOT NULL DEFAULT '[]',
    account_status TEXT NOT NULL DEFAULT 'pending' CHECK (
        account_status IN ('pending', 'approved', 'rejected', 'suspended')
    ),
    approval_status TEXT NOT NULL DEFAULT 'pending' CHECK (
        approval_status IN ('pending', 'approved', 'rejected')
    ),
    approved_by TEXT REFERENCES officers(id),
    approved_at TIMESTAMPTZ,
    rejection_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_officers_officer_id ON officers(officer_id);
CREATE INDEX IF NOT EXISTS idx_officers_status ON officers(account_status);
CREATE INDEX IF NOT EXISTS idx_officers_email ON officers(email);

-- Enforce immutability of officer_id once assigned
CREATE OR REPLACE FUNCTION prevent_officer_id_change()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.officer_id IS NOT NULL AND NEW.officer_id IS DISTINCT FROM OLD.officer_id THEN
        RAISE EXCEPTION 'Officer ID (%) is permanent and cannot be modified.', OLD.officer_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_officer_id_change ON officers;
CREATE TRIGGER trg_prevent_officer_id_change
BEFORE UPDATE ON officers
FOR EACH ROW EXECUTE FUNCTION prevent_officer_id_change();

-- Atomic Officer ID generator function
CREATE OR REPLACE FUNCTION generate_next_officer_id(p_prefix TEXT DEFAULT 'CIA-OFF')
RETURNS TEXT AS $$
DECLARE
    v_year INTEGER := EXTRACT(YEAR FROM NOW())::INTEGER;
    v_seq INTEGER;
BEGIN
    INSERT INTO officer_id_counters (year, last_seq)
    VALUES (v_year, 1)
    ON CONFLICT (year) DO UPDATE
        SET last_seq = officer_id_counters.last_seq + 1
    RETURNING last_seq INTO v_seq;

    RETURN FORMAT('%s-%s-%s', p_prefix, v_year, LPAD(v_seq::TEXT, 6, '0'));
END;
$$ LANGUAGE plpgsql;

-- 3. Server-side Sessions table (supports instant Admin revocation)
CREATE TABLE IF NOT EXISTS sessions (
    jti TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES officers(id) ON DELETE CASCADE,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT REFERENCES officers(id),
    revoke_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

-- 4. Append-Only Tamper-Evident Audit Logs (SHA-256 Hash Chain)
CREATE TABLE IF NOT EXISTS audit_logs (
    seq BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id TEXT,
    actor_officer_id TEXT,
    actor_role TEXT,
    action TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'security_alert')),
    target_type TEXT,
    target_id TEXT,
    ip_address TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_severity ON audit_logs(severity);

CREATE OR REPLACE FUNCTION prevent_audit_log_tampering()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit logs are strictly append-only and cannot be modified or deleted.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_logs;
CREATE TRIGGER trg_audit_no_update
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_tampering();

-- 5. Investigations / Cases Foundation (Phase 1 access-controlled scaffold)
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL UNIQUE,
    case_reference TEXT NOT NULL,
    title TEXT NOT NULL,
    lawful_purpose TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'closed', 'archived')),
    owner_user_id TEXT NOT NULL REFERENCES officers(id),
    owner_officer_id TEXT NOT NULL,
    shared_with_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_investigations_owner ON investigations(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_investigations_case_id ON investigations(case_id);

COMMIT;
