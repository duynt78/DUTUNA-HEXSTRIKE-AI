PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
INSERT OR IGNORE INTO tenants(id,name,slug) VALUES('default','DUTUNA Workspace','default');

CREATE TABLE IF NOT EXISTS tenant_memberships (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  PRIMARY KEY(tenant_id,user_id)
);
INSERT OR IGNORE INTO tenant_memberships(tenant_id,user_id,role,active)
  SELECT 'default',id,role,active FROM users;

ALTER TABLE assets ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default' REFERENCES tenants(id);
ALTER TABLE approvals ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default' REFERENCES tenants(id);
ALTER TABLE jobs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default' REFERENCES tenants(id);
ALTER TABLE findings ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default' REFERENCES tenants(id);
ALTER TABLE audit_events ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default' REFERENCES tenants(id);

ALTER TABLE tool_registry ADD COLUMN manifest_json TEXT;
ALTER TABLE tool_registry ADD COLUMN signature TEXT;
ALTER TABLE tool_registry ADD COLUMN key_id TEXT;
ALTER TABLE tool_registry ADD COLUMN handler_id TEXT;
ALTER TABLE tool_registry ADD COLUMN updated_at TEXT;

CREATE TABLE IF NOT EXISTS ai_analyses (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  asset_id TEXT NOT NULL REFERENCES assets(id),
  finding_id TEXT REFERENCES findings(id),
  engine TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical','unknown')),
  confidence REAL NOT NULL CHECK(confidence >= 0 AND confidence <= 1),
  rationale TEXT NOT NULL,
  recommendations_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  asset_id TEXT REFERENCES assets(id),
  title TEXT NOT NULL,
  format TEXT NOT NULL DEFAULT 'json' CHECK(format IN ('json','markdown')),
  report_json TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS agent_runs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  asset_id TEXT NOT NULL REFERENCES assets(id),
  status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed')),
  initiated_by TEXT NOT NULL REFERENCES users(id),
  summary TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_steps (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES agent_runs(id),
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  agent_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('completed','failed','skipped')),
  output_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_assets_tenant ON assets(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_tenant ON findings(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_tenant ON reports(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agents_tenant ON agent_runs(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_membership_user ON tenant_memberships(user_id,active);
