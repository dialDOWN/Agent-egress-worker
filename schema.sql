-- D1 schema for Agent Egress Worker audit log
-- Apply with: wrangler d1 execute agent-egress-audit --file=./schema.sql

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  tool TEXT,
  urlHash TEXT,
  hostHash TEXT,
  port INTEGER,
  method TEXT,
  decision TEXT,
  entryId TEXT,
  reason TEXT,
  approvalId TEXT,
  repoHash TEXT,
  ref TEXT,
  by TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit(tool);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit(decision);
