ALTER TABLE assets ADD COLUMN verification_token TEXT;
CREATE INDEX IF NOT EXISTS idx_assets_verification ON assets(tenant_id,verification_status);
