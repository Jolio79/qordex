-- Qordex Canonical Schema v0.1
-- PostgreSQL 16 + PostGIS 3.4

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS postgis;

-- 1. Network, Telecom, Power & AI Assets
CREATE TABLE IF NOT EXISTS assets (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id     TEXT UNIQUE NOT NULL,
    name            TEXT NOT NULL,
    asset_type      TEXT NOT NULL CHECK (asset_type IN (
                        'router', 'switch', 'firewall', 'vsat_terminal',
                        'microwave_radio', 'olt', 'server', 'power_system',
                        'ai_endpoint', 'site'
                    )),
    vendor          TEXT,
    model           TEXT,
    os_version      TEXT,
    mgmt_ip         INET,
    h3_index        TEXT,                          -- Uber H3 cell index (optional)
    geom            GEOMETRY(Point, 4326),         -- WGS84 GPS coordinates
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_assets_geom ON assets USING GIST (geom);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets (asset_type);
CREATE INDEX IF NOT EXISTS idx_assets_h3   ON assets (h3_index);

-- 2. Physical & Logical Links (Fiber, Microwave, VSAT, WAN)
CREATE TABLE IF NOT EXISTS links (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id     TEXT UNIQUE NOT NULL,
    name            TEXT NOT NULL,
    link_type       TEXT NOT NULL CHECK (link_type IN (
                        'fiber', 'microwave', 'vsat_geo', 'vsat_meo', 'vsat_leo', 'wan_logical'
                    )),
    src_asset_id    UUID REFERENCES assets(id) ON DELETE CASCADE,
    dst_asset_id    UUID REFERENCES assets(id) ON DELETE CASCADE,
    capacity_mbps   NUMERIC(12, 2),
    length_km       NUMERIC(10, 3),
    srlg_group      TEXT,                          -- Shared Risk Link Group
    geom            GEOMETRY(LineString, 4326),    -- Fiber trench or RF/Sat path
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_links_geom ON links USING GIST (geom);
CREATE INDEX IF NOT EXISTS idx_links_srlg ON links (srlg_group);

-- 3. Geolocation Provenance & Confidence
CREATE TABLE IF NOT EXISTS location_provenance (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source_type     TEXT NOT NULL CHECK (source_type IN (
                        'gnss_field', 'otdr_calc', 'manual_survey',
                        'cad_import', 'snmp_syslocation', 'inferred'
                    )),
    accuracy_m      NUMERIC(10, 2),
    confidence      NUMERIC(3, 2) CHECK (confidence >= 0 AND confidence <= 1),
    observed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    evidence_ref    TEXT
);

CREATE INDEX IF NOT EXISTS idx_loc_prov_asset ON location_provenance (asset_id);

-- 4. Cryptographic Inventory & PQC Findings (CycloneDX CBOM / NIST IR 8547)
CREATE TABLE IF NOT EXISTS crypto_findings (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    protocol        TEXT NOT NULL,                 -- SSH, TLS, IPsec, SNMPv3, QKD...
    algorithm       TEXT NOT NULL,                 -- RSA-2048, ECDSA-P256, ML-KEM-768...
    key_size_bits   INT,
    pqc_status      TEXT NOT NULL CHECK (pqc_status IN (
                        'quantum_vulnerable', 'hybrid_transition', 'pqc_ready', 'unknown'
                    )),
    severity        TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    remediation     TEXT,
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    raw_evidence    JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_crypto_asset  ON crypto_findings (asset_id);
CREATE INDEX IF NOT EXISTS idx_crypto_status ON crypto_findings (pqc_status);

-- 5. IPOE Governance Audit Log (Identity, Policy, Observability, Evidence)
CREATE TABLE IF NOT EXISTS ipoe_audit_log (
    id              BIGSERIAL PRIMARY KEY,
    event_time      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_identity  TEXT NOT NULL,                 -- User, CLI, or Local Agent ID
    policy_ref      TEXT NOT NULL,                 -- RoE / Policy ID governing the action
    action_type     TEXT NOT NULL,                 -- audit_scan, dry_run, human_approval, remediation
    target_ref      TEXT,                          -- Asset/Link/Scope ID
    outcome         TEXT NOT NULL CHECK (outcome IN ('allowed', 'denied', 'dry_run_ok', 'failed')),
    evidence_hash   TEXT NOT NULL,                 -- SHA-256 of input/output artifact
    details         JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_ipoe_time  ON ipoe_audit_log (event_time DESC);
CREATE INDEX IF NOT EXISTS idx_ipoe_actor ON ipoe_audit_log (actor_identity);
