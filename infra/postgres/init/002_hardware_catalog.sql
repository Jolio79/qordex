-- Qordex Migration v0.2 : Extensible Asset/Link Taxonomies & Hardware Catalog
-- Compatible with 001_initial_schema.sql

-- 1. Open Asset Categories (21 telecom, satellite, security, QKD, IT, power & OT families)
CREATE TABLE IF NOT EXISTS asset_categories (
    code        TEXT PRIMARY KEY,
    domain      TEXT NOT NULL,
    label       TEXT NOT NULL
);

INSERT INTO asset_categories (code, domain, label) VALUES
    ('site',              'facility',    'Physical Site / POP / Teleport / Data Center'),
    ('router',            'ip_network',  'Core / Edge / BNG / CPE Router'),
    ('switch',            'ip_network',  'Data Center / Campus / Industrial Switch'),
    ('sdwan_wlan',        'ip_network',  'SD-WAN Appliance / WLAN Controller / Access Point'),
    ('dwdm_otn',          'transport',   'Optical DWDM / OTN / ROADM / SDH Transport'),
    ('microwave_radio',   'transport',   'Microwave / E-Band Radio Link Equipment'),
    ('olt',               'fixed_access','FTTH Optical Line Terminal (OLT / MSAN)'),
    ('ont_cpe',           'fixed_access','Subscriber ONT / xDSL / Fiber CPE'),
    ('vsat_terminal',     'satellite',   'VSAT Hub / Gateway / Remote Satellite Modem'),
    ('rf_subsystem',      'satellite',   'Teleport RF Subsystem (BUC, SSPA, TWTA, LNB, Antenna, Matrix, ACU)'),
    ('ran_base_station',  'mobile',      'Mobile RAN (BBU, RRU, AAU, Small Cell)'),
    ('mobile_core',       'mobile',      'Mobile Packet Core (EPC / 5GC / UPF)'),
    ('firewall',          'security',    'NGFW / Perimeter Firewall / Security Appliance'),
    ('load_balancer',     'security',    'ADC / Load Balancer / WAF / DDoS / DDI'),
    ('hsm_qkd',           'quantum',     'HSM / PKI / QKD / QRNG Cryptographic Node'),
    ('server',            'compute',     'Physical Server / Hypervisor / Collector'),
    ('storage_san',       'compute',     'Enterprise SAN / NAS Storage Array'),
    ('ai_endpoint',       'ai',          'Sovereign Local AI / RAG / Guardrail Endpoint'),
    ('power_system',      'energy',      '48V DC Rectifier / UPS / Solar Inverter / Battery Bank'),
    ('generator_cooling', 'energy',      'Diesel Generator / ATS Controller / Precision Cooling'),
    ('ot_scada_rtu',      'industrial',  'OT / SCADA / RTU / Intelligent PDU / Environmental Probe')
ON CONFLICT (code) DO NOTHING;

-- 2. Open Link Categories (10 physical & logical transport types)
CREATE TABLE IF NOT EXISTS link_categories (
    code        TEXT PRIMARY KEY,
    label       TEXT NOT NULL
);

INSERT INTO link_categories (code, label) VALUES
    ('fiber',           'Dark / Lit Optical Fiber Span'),
    ('dwdm_optical',    'DWDM / OTN High-Capacity Wavelength Span'),
    ('qkd_optical',     'Dedicated Quantum Key Distribution Fiber Channel'),
    ('pon_ftth',        'GPON / XGS-PON Access Distribution'),
    ('microwave',       'Terrestrial Microwave / Millimeter-Wave Hop'),
    ('vsat_geo',        'GEO Satellite Link'),
    ('vsat_meo',        'MEO Satellite Link'),
    ('vsat_leo',        'LEO Satellite Link'),
    ('mobile_backhaul', 'RAN Fronthaul / Backhaul Link'),
    ('wan_logical',     'Logical Overlay / MPLS / IPsec WAN Tunnel')
ON CONFLICT (code) DO NOTHING;

-- 3. Multi-Vendor Hardware Catalog (Curated Telecom/Sat + NetBox Devicetype Library)
CREATE TABLE IF NOT EXISTS hardware_catalog (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vendor          TEXT NOT NULL,
    model           TEXT NOT NULL,
    category_code   TEXT NOT NULL REFERENCES asset_categories(code),
    series          TEXT,
    default_os      TEXT,
    u_height        NUMERIC(4, 1),
    specs           JSONB NOT NULL DEFAULT '{}'::jsonb,
    source          TEXT NOT NULL DEFAULT 'qordex_curated',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (vendor, model)
);

CREATE INDEX IF NOT EXISTS idx_hw_catalog_cat    ON hardware_catalog (category_code);
CREATE INDEX IF NOT EXISTS idx_hw_catalog_vendor ON hardware_catalog (vendor);
CREATE INDEX IF NOT EXISTS idx_hw_catalog_source ON hardware_catalog (source);

-- 4. Drop rigid CHECK constraints on assets.asset_type and links.link_type, attach open FKs
DO $$ DECLARE con_name TEXT; BEGIN FOR con_name IN SELECT c.conname FROM pg_constraint c JOIN pg_class t ON c.conrelid = t.oid WHERE t.relname = 'assets' AND c.contype = 'c' AND pg_get_constraintdef(c.oid) ILIKE '\%asset_type\%' LOOP EXECUTE format('ALTER TABLE assets DROP CONSTRAINT \%I', con_name); END LOOP;      FOR con_name IN SELECT c.conname FROM pg_constraint c JOIN pg_class t ON c.conrelid = t.oid WHERE t.relname = 'links' AND c.contype = 'c' AND pg_get_constraintdef(c.oid) ILIKE '\%link_type\%' LOOP EXECUTE format('ALTER TABLE links DROP CONSTRAINT \%I', con_name); END LOOP; END $$;

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_assets_asset_type') THEN ALTER TABLE assets ADD CONSTRAINT fk_assets_asset_type FOREIGN KEY (asset_type) REFERENCES asset_categories(code); END IF;      IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_links_link_type') THEN ALTER TABLE links ADD CONSTRAINT fk_links_link_type FOREIGN KEY (link_type) REFERENCES link_categories(code); END IF; END $$;

ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS catalog_id UUID REFERENCES hardware_catalog(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_assets_catalog ON assets (catalog_id);
