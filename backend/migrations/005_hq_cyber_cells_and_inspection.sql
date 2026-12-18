-- ==============================================================================
-- CYBER INTEL AI — Migration 005: HQ & Cyber Cell Multi-Tenant RBAC +
-- Controlled HQ Inspection Access + Case-Free OSINT Search Tracking
--
-- Purely additive, non-destructive migration:
--   1. cyber_cells: Organisational Cyber Cells with designated Incharge (Cell Admin)
--   2. officers: Adds nullable cyber_cell_id + extends role CHECK for hq_admin & cell_admin
--   3. osint_search_id_counters + osint_searches: Automatic CIA-OSINT-YYYY-NNNNNN
--      activity tracking without requiring a Case ID
--   4. hq_inspection_requests + hq_inspection_access_logs: Time-bounded, scoped,
--      Cell-Admin-approved HQ inspection access workflow
-- ==============================================================================

BEGIN;

-- 1. Cyber Cells directory
CREATE TABLE IF NOT EXISTS cyber_cells (
    cell_id TEXT PRIMARY KEY,
    cell_name TEXT NOT NULL UNIQUE,
    jurisdiction TEXT NOT NULL,
    incharge_user_id TEXT REFERENCES officers(id),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_by TEXT REFERENCES officers(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cyber_cells_incharge ON cyber_cells(incharge_user_id);

-- 2. Extend officers with cyber_cell_id and hq_admin / cell_admin roles
ALTER TABLE officers
    ADD COLUMN IF NOT EXISTS cyber_cell_id TEXT REFERENCES cyber_cells(cell_id);

CREATE INDEX IF NOT EXISTS idx_officers_cyber_cell ON officers(cyber_cell_id);

ALTER TABLE officers DROP CONSTRAINT IF EXISTS officers_role_check;
ALTER TABLE officers
    ADD CONSTRAINT officers_role_check CHECK (
        role IN (
            'super_admin',
            'hq_admin',
            'cell_admin',
            'admin',
            'senior_officer',
            'investigating_officer',
            'auditor'
        )
    );

-- 3. Annual sequential counter for OSINT Search IDs (CIA-OSINT-YYYY-NNNNNN)
CREATE TABLE IF NOT EXISTS osint_search_id_counters (
    year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

-- 4. Case-free Officer OSINT Search Activity Log
CREATE TABLE IF NOT EXISTS osint_searches (
    search_id TEXT PRIMARY KEY,
    officer_user_id TEXT NOT NULL REFERENCES officers(id),
    officer_id TEXT NOT NULL,
    cyber_cell_id TEXT REFERENCES cyber_cells(cell_id),
    case_id TEXT REFERENCES investigations(case_id) ON DELETE SET NULL,
    module TEXT NOT NULL,
    masked_target TEXT NOT NULL,
    target_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partial', 'failed')),
    sources_json TEXT NOT NULL DEFAULT '[]',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    findings_count INTEGER NOT NULL DEFAULT 0,
    findings_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_osint_searches_cell ON osint_searches(cyber_cell_id);
CREATE INDEX IF NOT EXISTS idx_osint_searches_officer ON osint_searches(officer_user_id);
CREATE INDEX IF NOT EXISTS idx_osint_searches_officer_id ON osint_searches(officer_id);
CREATE INDEX IF NOT EXISTS idx_osint_searches_created ON osint_searches(created_at);

-- 5. HQ Inspection & Data-Access Requests (Controlled, Scoped, Time-Bounded)
CREATE TABLE IF NOT EXISTS hq_inspection_requests (
    request_id TEXT PRIMARY KEY,
    hq_requester_user_id TEXT NOT NULL REFERENCES officers(id),
    hq_requester_officer_id TEXT NOT NULL,
    target_cell_id TEXT NOT NULL REFERENCES cyber_cells(cell_id),
    purpose_category TEXT NOT NULL CHECK (
        purpose_category IN (
            'performance_monitoring',
            'work_verification',
            'administrative_inspection',
            'compliance_review',
            'internal_audit',
            'authorised_investigation'
        )
    ),
    reason TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (
        scope_type IN ('officer_history', 'search_ids', 'date_range', 'findings')
    ),
    scope_json TEXT NOT NULL DEFAULT '{}',
    requested_duration_hours INTEGER NOT NULL CHECK (requested_duration_hours >= 1 AND requested_duration_hours <= 168),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'approved', 'rejected', 'revoked', 'expired')
    ),
    decided_by_user_id TEXT REFERENCES officers(id),
    decided_by_officer_id TEXT,
    decision_note TEXT,
    decided_at TIMESTAMPTZ,
    access_starts_at TIMESTAMPTZ,
    access_expires_at TIMESTAMPTZ,
    revoked_by_user_id TEXT REFERENCES officers(id),
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_hq_insp_target_cell ON hq_inspection_requests(target_cell_id);
CREATE INDEX IF NOT EXISTS idx_hq_insp_requester ON hq_inspection_requests(hq_requester_user_id);
CREATE INDEX IF NOT EXISTS idx_hq_insp_status ON hq_inspection_requests(status);

-- 6. Inspection Record View & Export Accountability Log
CREATE TABLE IF NOT EXISTS hq_inspection_access_logs (
    access_log_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES hq_inspection_requests(request_id) ON DELETE CASCADE,
    hq_user_id TEXT NOT NULL REFERENCES officers(id),
    hq_officer_id TEXT NOT NULL,
    target_cell_id TEXT NOT NULL REFERENCES cyber_cells(cell_id),
    action TEXT NOT NULL CHECK (action IN ('records_viewed', 'records_exported')),
    search_ids_json TEXT NOT NULL DEFAULT '[]',
    records_count INTEGER NOT NULL DEFAULT 0,
    sha256_hash TEXT,
    ip_address TEXT,
    accessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_hq_insp_access_req ON hq_inspection_access_logs(request_id);
CREATE INDEX IF NOT EXISTS idx_hq_insp_access_cell ON hq_inspection_access_logs(target_cell_id);

COMMIT;
