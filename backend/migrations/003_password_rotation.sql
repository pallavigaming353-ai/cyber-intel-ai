-- ==============================================================================
-- CYBER INTEL AI — Migration 003: Mandatory Initial Password Rotation
-- ==============================================================================

BEGIN;

ALTER TABLE officers
    ADD COLUMN IF NOT EXISTS must_rotate_password BOOLEAN NOT NULL DEFAULT FALSE;

COMMIT;
