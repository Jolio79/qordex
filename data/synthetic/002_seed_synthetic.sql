-- Qordex Synthetic Seed v0.1 (PL04)
-- 100% synthetic telecom & network topology

INSERT INTO assets (external_id, name, asset_type, vendor, model, os_version, mgmt_ip, geom, metadata)
VALUES
  ('SITE-CORE-01', 'Core-POP-Alpha', 'router', 'Cisco', 'ASR9000', 'IOS-XR 7.9', '10.10.0.1',
   ST_SetSRID(ST_MakePoint(11.5021, 3.8480), 4326), '{"tier": "core"}'::jsonb),
  ('SITE-AGG-02',  'Agg-POP-Beta',   'microwave_radio', 'Huawei', 'RTN950', 'VRP 8.21', '10.10.0.2',
   ST_SetSRID(ST_MakePoint(9.7679, 4.0511), 4326), '{"tier": "aggregation"}'::jsonb),
  ('SITE-REM-03',  'Remote-VSAT-Gamma', 'vsat_terminal', 'iDirect', 'X7', 'Evolution 4.3', '10.10.0.3',
   ST_SetSRID(ST_MakePoint(13.6846, 4.5773), 4326), '{"tier": "access", "power": "solar_offgrid"}'::jsonb)
ON CONFLICT (external_id) DO NOTHING;

INSERT INTO links (external_id, name, link_type, src_asset_id, dst_asset_id, capacity_mbps, length_km, srlg_group, geom)
VALUES
  ('LNK-FIB-01', 'Fiber-Trench-Main', 'fiber',
   (SELECT id FROM assets WHERE external_id = 'SITE-CORE-01'),
   (SELECT id FROM assets WHERE external_id = 'SITE-AGG-02'),
   100000, 210.5, 'SRLG-AXIS-WEST',
   ST_SetSRID(ST_MakeLine(ARRAY[
     ST_MakePoint(11.5021, 3.8480),
     ST_MakePoint(10.6500, 3.9200),
     ST_MakePoint(9.7679, 4.0511)
   ]), 4326)),
  ('LNK-FIB-02', 'Fiber-Trench-Backup', 'fiber',
   (SELECT id FROM assets WHERE external_id = 'SITE-CORE-01'),
   (SELECT id FROM assets WHERE external_id = 'SITE-AGG-02'),
   100000, 228.0, 'SRLG-AXIS-SOUTH',
   ST_SetSRID(ST_MakeLine(ARRAY[
     ST_MakePoint(11.5021, 3.8480),
     ST_MakePoint(10.7200, 3.7100),
     ST_MakePoint(9.7679, 4.0511)
   ]), 4326)),
  ('LNK-FH-01', 'Microwave-Hop-East', 'microwave',
   (SELECT id FROM assets WHERE external_id = 'SITE-CORE-01'),
   (SELECT id FROM assets WHERE external_id = 'SITE-REM-03'),
   2000, 255.0, 'SRLG-RF-EAST',
   ST_SetSRID(ST_MakeLine(ST_MakePoint(11.5021, 3.8480), ST_MakePoint(13.6846, 4.5773)), 4326)),
  ('LNK-SAT-01', 'VSAT-MEO-Backhaul', 'vsat_meo',
   (SELECT id FROM assets WHERE external_id = 'SITE-REM-03'),
   (SELECT id FROM assets WHERE external_id = 'SITE-CORE-01'),
   500, NULL, 'SRLG-SAT-MEO',
   ST_SetSRID(ST_MakeLine(ST_MakePoint(13.6846, 4.5773), ST_MakePoint(11.5021, 3.8480)), 4326))
ON CONFLICT (external_id) DO NOTHING;

INSERT INTO location_provenance (asset_id, source_type, accuracy_m, confidence, evidence_ref)
SELECT id, 'gnss_field', 2.5, 0.98, 'synthetic_survey_001'
FROM assets WHERE external_id = 'SITE-CORE-01';

INSERT INTO crypto_findings (asset_id, protocol, algorithm, key_size_bits, pqc_status, severity, remediation)
SELECT id, 'SSH', 'RSA-2048', 2048, 'quantum_vulnerable', 'high', 'Plan hybrid ML-KEM / Ed25519 transition'
FROM assets WHERE external_id = 'SITE-CORE-01';

INSERT INTO ipoe_audit_log (actor_identity, policy_ref, action_type, target_ref, outcome, evidence_hash)
VALUES ('qordex-cli-local', 'POLICY-SYNTH-01', 'audit_scan', 'SITE-CORE-01', 'allowed', 'sha256:synthetic_seed_ok');
