-- ==============================================================================
-- CYBER INTEL AI — Phase 2 & Phase 3 PostgreSQL Migration
-- Adds:
--   1. osint_runs (tracks every OSINT search against Officer ID, Case ID, purpose, timestamps)
--   2. osint_findings (source-backed intelligence records with status, confidence, provenance)
--   3. export_logs (tracks every report/case export against Officer ID)
-- ==============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS osint_runs (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    lawful_purpose TEXT NOT NULL,
    modules_requested_json TEXT NOT NULL DEFAULT '[]',
    sources_consulted_json TEXT NOT NULL DEFAULT '[]',
    findings_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partial', 'failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_osint_runs_case ON osint_runs(case_id);
CREATE INDEX IF NOT EXISTS idx_osint_runs_officer ON osint_runs(officer_user_id);
CREATE INDEX IF NOT EXISTS idx_osint_runs_officer_id ON osint_runs(officer_id);
CREATE INDEX IF NOT EXISTS idx_osint_runs_created ON osint_runs(created_at);

CREATE TABLE IF NOT EXISTS osint_findings (
    finding_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES osint_runs(run_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    officer_id TEXT NOT NULL,
    module TEXT NOT NULL,
    category TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    data_status TEXT NOT NULL CHECK (
        data_status IN ('found', 'not_found', 'unavailable', 'rate_limited', 'not_configured')
    ),
    confidence TEXT NOT NULL DEFAULT 'unverified' CHECK (
        confidence IN ('high', 'medium', 'low', 'informational', 'unverified')
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('unverified', 'verified', 'rejected')
    ),
    summary TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_osint_findings_run ON osint_findings(run_id);
CREATE INDEX IF NOT EXISTS idx_osint_findings_case ON osint_findings(case_id);

CREATE TABLE IF NOT EXISTS export_logs (
    export_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    export_format TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    ip_address TEXT,
    exported_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_export_logs_case ON export_logs(case_id);
CREATE INDEX IF NOT EXISTS idx_export_logs_officer ON export_logs(officer_user_id);

COMMIT;
