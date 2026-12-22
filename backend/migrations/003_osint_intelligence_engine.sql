-- ==============================================================================
-- CYBER INTEL AI — Migration 003: P2 OSINT Intelligence Engine & Evidence Vault
-- Non-destructive additive schema for PostgreSQL 15+.
-- Covers:
--   - Normalized investigation runs & per-provider execution tracking
--   - Unified observations with strict provenance, freshness, and raw/normalized split
--   - Content-addressed SHA-256 Evidence Vault records with duplicate tracking
--   - Entity correlation nodes, explainable relationships, and chronological timeline
--   - Exported investigation report records (PDF / JSON)
-- ==============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS run_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS evidence_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE OR REPLACE FUNCTION generate_next_prefixed_id(p_table TEXT, p_prefix TEXT)
RETURNS TEXT AS $$
DECLARE
    v_year INTEGER := EXTRACT(YEAR FROM NOW())::INTEGER;
    v_seq INTEGER;
BEGIN
    IF p_table = 'run_id_counters' THEN
        INSERT INTO run_id_counters (year, last_seq) VALUES (v_year, 1)
        ON CONFLICT (year) DO UPDATE SET last_seq = run_id_counters.last_seq + 1
        RETURNING last_seq INTO v_seq;
    ELSIF p_table = 'evidence_id_counters' THEN
        INSERT INTO evidence_id_counters (year, last_seq) VALUES (v_year, 1)
        ON CONFLICT (year) DO UPDATE SET last_seq = evidence_id_counters.last_seq + 1
        RETURNING last_seq INTO v_seq;
    ELSE
        RAISE EXCEPTION 'Unsupported counter table: %', p_table;
    END IF;
    RETURN FORMAT('%s-%s-%s', p_prefix, v_year, LPAD(v_seq::TEXT, 6, '0'));
END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS osint_runs (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    requested_by_user_id TEXT NOT NULL REFERENCES officers(id),
    requested_by_officer_id TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    lawful_purpose TEXT NOT NULL,
    providers_requested_json TEXT NOT NULL DEFAULT '[]',
    use_mock BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'running' CHECK (
        status IN ('pending', 'running', 'completed', 'partial', 'failed', 'cancelled')
    ),
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_osint_runs_case ON osint_runs(case_id);
CREATE INDEX IF NOT EXISTS idx_osint_runs_status ON osint_runs(status);

CREATE TABLE IF NOT EXISTS provider_executions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES osint_runs(run_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    provider_name TEXT NOT NULL,
    category TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'live',
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'running', 'ok', 'no_data', 'not_configured', 'rate_limited', 'timeout', 'cancelled', 'error')
    ),
    error_class TEXT,
    error_message TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    observation_count INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_provider_exec_run ON provider_executions(run_id);

CREATE TABLE IF NOT EXISTS osint_observations (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES osint_runs(run_id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    provider_name TEXT NOT NULL,
    category TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'live',
    data_status TEXT NOT NULL CHECK (
        data_status IN ('found', 'not_found', 'unavailable', 'rate_limited', 'not_configured', 'mock')
    ),
    observation_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_payload_json TEXT NOT NULL DEFAULT '{}',
    normalized_json TEXT NOT NULL DEFAULT '{}',
    confidence TEXT NOT NULL DEFAULT 'low' CHECK (
        confidence IN ('high', 'medium', 'low', 'informational')
    ),
    confidence_rationale TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('unverified', 'verified', 'rejected')
    ),
    freshness_status TEXT NOT NULL DEFAULT 'fresh',
    limitations TEXT NOT NULL DEFAULT '',
    evidence_sha256 TEXT,
    retrieved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_osint_obs_case ON osint_observations(case_id);
CREATE INDEX IF NOT EXISTS idx_osint_obs_run ON osint_observations(run_id);
CREATE INDEX IF NOT EXISTS idx_osint_obs_entity ON osint_observations(entity_type, entity_value);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    run_id TEXT REFERENCES osint_runs(run_id) ON DELETE SET NULL,
    observation_id TEXT REFERENCES osint_observations(id) ON DELETE SET NULL,
    artifact_name TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    content_type TEXT NOT NULL,
    byte_size BIGINT NOT NULL,
    sha256_hash TEXT NOT NULL,
    storage_relpath TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    acquisition_method TEXT NOT NULL,
    collected_by_user_id TEXT NOT NULL REFERENCES officers(id),
    collected_by_officer_id TEXT NOT NULL,
    is_duplicate BOOLEAN NOT NULL DEFAULT FALSE,
    duplicate_of_evidence_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_artifacts(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_artifacts(case_id, sha256_hash);

CREATE TABLE IF NOT EXISTS intel_entities (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    display_label TEXT NOT NULL,
    observation_count INTEGER NOT NULL DEFAULT 1,
    source_providers_json TEXT NOT NULL DEFAULT '[]',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (case_id, entity_type, canonical_value)
);

CREATE INDEX IF NOT EXISTS idx_intel_entities_case ON intel_entities(case_id);

CREATE TABLE IF NOT EXISTS intel_relationships (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    src_entity_id TEXT NOT NULL REFERENCES intel_entities(id) ON DELETE CASCADE,
    dst_entity_id TEXT NOT NULL REFERENCES intel_entities(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    match_strength TEXT NOT NULL CHECK (match_strength IN ('confirmed_exact', 'corroborated', 'possible_lead')),
    confidence_rationale TEXT NOT NULL,
    explanation TEXT NOT NULL,
    supporting_providers_json TEXT NOT NULL DEFAULT '[]',
    supporting_observation_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    first_observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (case_id, src_entity_id, dst_entity_id, relation_type)
);

CREATE INDEX IF NOT EXISTS idx_intel_rels_case ON intel_relationships(case_id);

CREATE TABLE IF NOT EXISTS timeline_events (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    run_id TEXT REFERENCES osint_runs(run_id) ON DELETE SET NULL,
    observation_id TEXT REFERENCES osint_observations(id) ON DELETE SET NULL,
    event_time TIMESTAMPTZ NOT NULL,
    event_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    summary TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'informational',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_timeline_case_time ON timeline_events(case_id, event_time);

CREATE TABLE IF NOT EXISTS case_reports (
    report_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES investigations(case_id) ON DELETE CASCADE,
    format TEXT NOT NULL CHECK (format IN ('json', 'pdf')),
    generated_by_user_id TEXT NOT NULL REFERENCES officers(id),
    generated_by_officer_id TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    byte_size BIGINT NOT NULL,
    generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_case_reports_case ON case_reports(case_id);

COMMIT;
