-- ==============================================================================
-- CYBER INTEL AI — Migration 006: Advanced Intelligence Engine,
-- Common Evidence Schema, Cell-Isolated Knowledge Graph & Active Scan Governance
--
-- Purely additive, non-destructive migration:
--   1. intelligence_jobs & intelligence_job_tasks: Multi-tool orchestration
--      job tracking with partial results, retries, cancellation, and attribution
--   2. normalized_evidence: Common Evidence Schema (all 21 required provenance,
--      confidence, verification, classification, and contradiction fields)
--   3. kg_entities & kg_relationships: Persistent PostgreSQL Knowledge Graph
--      strictly isolated by Cyber Cell (with optional OpenCTI STIX 2.1 sync IDs)
--   4. active_scan_authorisations: Explicit lawful authorisation records required
--      before any active assessment tool (Nuclei) may execute against a target
-- ==============================================================================

BEGIN;

-- 1. Multi-tool Intelligence Orchestration Jobs
CREATE TABLE IF NOT EXISTS intelligence_jobs (
    job_id TEXT PRIMARY KEY,
    search_id TEXT NOT NULL REFERENCES osint_searches(search_id) ON DELETE CASCADE,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    identifier_type TEXT NOT NULL CHECK (
        identifier_type IN (
            'phone', 'email', 'username', 'profile_url',
            'domain', 'ip', 'url', 'file_hash'
        )
    ),
    masked_target TEXT NOT NULL,
    target_sha256 TEXT NOT NULL,
    execution_mode TEXT NOT NULL DEFAULT 'passive' CHECK (
        execution_mode IN ('passive', 'authorised_active')
    ),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')
    ),
    execution_plan_json TEXT NOT NULL DEFAULT '{}',
    modules_requested_json TEXT NOT NULL DEFAULT '[]',
    modules_completed_json TEXT NOT NULL DEFAULT '[]',
    modules_failed_json TEXT NOT NULL DEFAULT '[]',
    evidence_count INTEGER NOT NULL DEFAULT 0,
    relationships_count INTEGER NOT NULL DEFAULT 0,
    contradictions_count INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_intel_jobs_search ON intelligence_jobs(search_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_cell ON intelligence_jobs(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_officer ON intelligence_jobs(officer_user_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_case ON intelligence_jobs(case_id);
CREATE INDEX IF NOT EXISTS idx_intel_jobs_created ON intelligence_jobs(created_at);

-- 2. Individual Worker/Adapter Tasks inside an Orchestration Job
CREATE TABLE IF NOT EXISTS intelligence_job_tasks (
    task_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES intelligence_jobs(job_id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    worker_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN (
            'queued', 'running', 'completed', 'partial', 'failed',
            'not_configured', 'rate_limited', 'cancelled', 'blocked_policy'
        )
    ),
    attempts INTEGER NOT NULL DEFAULT 0,
    duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_intel_tasks_job ON intelligence_job_tasks(job_id);
CREATE INDEX IF NOT EXISTS idx_intel_tasks_tool ON intelligence_job_tasks(tool_name);

-- 3. Common Evidence Schema (21 standardized provenance & quality fields)
CREATE TABLE IF NOT EXISTS normalized_evidence (
    evidence_id TEXT PRIMARY KEY,
    job_id TEXT REFERENCES intelligence_jobs(job_id) ON DELETE CASCADE,
    search_id TEXT NOT NULL REFERENCES osint_searches(search_id) ON DELETE CASCADE,
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    officer_id TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (
        source_type IN (
            'internal_osint',
            'threat_intel_platform',
            'passive_recon_worker',
            'active_assessment_worker',
            'knowledge_graph'
        )
    ),
    source_url TEXT NOT NULL,
    target_identifier TEXT NOT NULL,
    target_type TEXT NOT NULL,
    observed_entity_type TEXT NOT NULL,
    observed_entity_value TEXT NOT NULL,
    finding_summary TEXT NOT NULL,
    raw_reference_hash TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_timestamp TIMESTAMPTZ,
    confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.25 CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('verified', 'corroborated', 'unverified', 'disputed', 'false_positive')
    ),
    classification TEXT NOT NULL DEFAULT 'unverified_indicator' CHECK (
        classification IN (
            'verified_fact',
            'corroborated_indicator',
            'unverified_indicator',
            'analytical_hypothesis',
            'false_positive',
            'contradictory_evidence'
        )
    ),
    false_positive_risk TEXT NOT NULL DEFAULT 'medium' CHECK (
        false_positive_risk IN ('low', 'medium', 'high')
    ),
    contradiction_flags_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_norm_ev_job ON normalized_evidence(job_id);
CREATE INDEX IF NOT EXISTS idx_norm_ev_search ON normalized_evidence(search_id);
CREATE INDEX IF NOT EXISTS idx_norm_ev_cell ON normalized_evidence(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_norm_ev_entity ON normalized_evidence(observed_entity_type, observed_entity_value);
CREATE INDEX IF NOT EXISTS idx_norm_ev_hash ON normalized_evidence(raw_reference_hash);

-- 4. Persistent Knowledge Graph Entities (Cyber Cell isolated)
CREATE TABLE IF NOT EXISTS kg_entities (
    entity_id TEXT PRIMARY KEY,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    entity_type TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.30 CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('verified', 'corroborated', 'unverified', 'disputed', 'false_positive')
    ),
    source_tools_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    opencti_stix_id TEXT,
    attributes_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_kg_entities_cell_val ON kg_entities(cyber_cell_id, entity_type, canonical_value);
CREATE INDEX IF NOT EXISTS idx_kg_entities_case ON kg_entities(case_id);

-- 5. Persistent Knowledge Graph Relationships (Evidence-backed, Cyber Cell isolated)
CREATE TABLE IF NOT EXISTS kg_relationships (
    relationship_id TEXT PRIMARY KEY,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    source_entity_id TEXT NOT NULL REFERENCES kg_entities(entity_id) ON DELETE CASCADE,
    target_entity_id TEXT NOT NULL REFERENCES kg_entities(entity_id) ON DELETE CASCADE,
    relationship_type TEXT NOT NULL,
    originating_evidence_id TEXT NOT NULL REFERENCES normalized_evidence(evidence_id) ON DELETE CASCADE,
    supporting_sources_json TEXT NOT NULL DEFAULT '[]',
    first_observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.30 CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    ),
    verification_status TEXT NOT NULL DEFAULT 'unverified' CHECK (
        verification_status IN ('verified', 'corroborated', 'unverified', 'disputed', 'false_positive')
    ),
    contradiction_notes_json TEXT NOT NULL DEFAULT '[]',
    opencti_stix_rel_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_kg_rel_cell ON kg_relationships(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_kg_rel_src ON kg_relationships(source_entity_id);
CREATE INDEX IF NOT EXISTS idx_kg_rel_tgt ON kg_relationships(target_entity_id);

-- 6. Explicit Target Authorisations for Active Assessment (e.g. Nuclei)
CREATE TABLE IF NOT EXISTS active_scan_authorisations (
    auth_id TEXT PRIMARY KEY,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    target_host TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'ip', 'url')),
    authorised_by_user_id TEXT NOT NULL REFERENCES officers(id),
    authorised_by_officer_id TEXT NOT NULL,
    lawful_authority_ref TEXT NOT NULL,
    approved_templates_json TEXT NOT NULL DEFAULT '[]',
    expires_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_active_auth_host ON active_scan_authorisations(target_host, status);
CREATE INDEX IF NOT EXISTS idx_active_auth_cell ON active_scan_authorisations(cyber_cell_id);

COMMIT;
