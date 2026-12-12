-- Qordex migration 0004
-- 1. H3 extension (the assets.h3_index column existed without it).
-- 2. Fix 0002: its ILIKE patterns were written '\%asset_type\%', which only
--    match a literal percent sign, so the old CHECK constraints on
--    assets.asset_type and links.link_type were never dropped and the new
--    categories (ont_cpe, rf_subsystem...) could not be inserted.
-- 3. Evidence level and NIST IR 8547 dates on findings.

-- A database created with the older PostGIS 3.4 image moves to the 3.7 scripts.
ALTER EXTENSION postgis UPDATE;

CREATE EXTENSION IF NOT EXISTS h3;
CREATE EXTENSION IF NOT EXISTS h3_postgis CASCADE;

DO $$
DECLARE
    con RECORD;
BEGIN
    FOR con IN
        SELECT t.relname AS table_name, c.conname
        FROM pg_constraint c
        JOIN pg_class t ON c.conrelid = t.oid
        WHERE c.contype = 'c'
          AND (
                (t.relname = 'assets' AND pg_get_constraintdef(c.oid) ILIKE '%asset_type%')
             OR (t.relname = 'links'  AND pg_get_constraintdef(c.oid) ILIKE '%link_type%')
          )
    LOOP
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', con.table_name, con.conname);
    END LOOP;
END $$;

-- Keep the H3 index valid when it is set (resolution-independent check).
ALTER TABLE assets DROP CONSTRAINT IF EXISTS chk_assets_h3_valid;
ALTER TABLE assets
    ADD CONSTRAINT chk_assets_h3_valid
    CHECK (h3_index IS NULL OR h3_is_valid_cell(h3_index::h3index)) NOT VALID;

ALTER TABLE crypto_findings
    ADD COLUMN IF NOT EXISTS evidence_level TEXT NOT NULL DEFAULT 'unknown'
        CHECK (evidence_level IN ('observed', 'inferred', 'unknown')),
    ADD COLUMN IF NOT EXISTS pqc_deprecated_after DATE,
    ADD COLUMN IF NOT EXISTS pqc_disallowed_after DATE,
    ADD COLUMN IF NOT EXISTS pqc_reference TEXT;

ALTER TABLE audit_findings
    ADD COLUMN IF NOT EXISTS evidence_level TEXT NOT NULL DEFAULT 'observed'
        CHECK (evidence_level IN ('observed', 'inferred', 'unknown'));

CREATE INDEX IF NOT EXISTS idx_crypto_disallowed ON crypto_findings (pqc_disallowed_after);
