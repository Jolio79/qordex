-- Qordex Migration v0.3 : Configuration & Security Audit Findings Table (PL07)

CREATE TABLE IF NOT EXISTS audit_findings (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    rule_id         TEXT NOT NULL,
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title           TEXT NOT NULL,
    description     TEXT NOT NULL,
    remediation     TEXT NOT NULL,
    evidence        JSONB NOT NULL DEFAULT '{}'::jsonb,
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_findings_asset ON audit_findings (asset_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_sev   ON audit_findings (severity);
CREATE INDEX IF NOT EXISTS idx_audit_findings_rule  ON audit_findings (rule_id);
