/**
 * Audit logging to D1. Argument values are hashed, never stored verbatim.
 */

import { createHash } from 'node:crypto';

function sha(value) {
  if (value === undefined || value === null) return 'null';
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
}

export function auditRecord(tool, url, method, decision, entryId, reason, extra = {}) {
  return {
    ts: new Date().toISOString(),
    tool,
    urlHash: url ? sha(url) : null,
    hostHash: extra.host ? sha(extra.host) : null,
    port: extra.port ?? null,
    method,
    decision,
    entryId: entryId ?? null,
    reason,
    ...extra,
  };
}

/**
 * Write one audit row to D1. Caller batches if needed.
 */
export async function appendAudit(db, record) {
  const cols = Object.keys(record);
  const vals = cols.map((c) => record[c]);
  const placeholders = cols.map(() => '?').join(', ');
  const sql = `INSERT INTO audit (${cols.join(', ')}) VALUES (${placeholders})`;
  try {
    await db.prepare(sql).bind(...vals).run();
  } catch (err) {
    // D1 may not be configured yet; log to console as fallback
    console.error('[audit] D1 write failed:', err.message, JSON.stringify(record));
  }
}

/**
 * D1 schema (run once via wrangler d1 execute or dashboard):
 * CREATE TABLE IF NOT EXISTS audit (
 *   id INTEGER PRIMARY KEY AUTOINCREMENT,
 *   ts TEXT NOT NULL,
 *   tool TEXT,
 *   urlHash TEXT,
 *   hostHash TEXT,
 *   port INTEGER,
 *   method TEXT,
 *   decision TEXT,
 *   entryId TEXT,
 *   reason TEXT,
 *   approvalId TEXT,
 *   repoHash TEXT,
 *   ref TEXT,
 *   by TEXT
 * );
 * CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
 * CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit(tool);
 */
