const SCHEMA = `
  CREATE TABLE IF NOT EXISTS fix_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    signature_hash TEXT NOT NULL UNIQUE,
    fix_template TEXT,
    usage_count INTEGER NOT NULL DEFAULT 0,
    validated INTEGER NOT NULL DEFAULT 0 CHECK (validated IN (0, 1)),
    confidence_score REAL NOT NULL DEFAULT 1.0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_fix_patterns_signature_hash
    ON fix_patterns(signature_hash);

  CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    findings_count INTEGER NOT NULL,
    resolution_source TEXT NOT NULL CHECK (resolution_source IN ('pattern-matched', 'llm-reasoned', 'mixed', 'static-only')),
    credits_used INTEGER
  );

  CREATE INDEX IF NOT EXISTS idx_scan_history_user_id
    ON scan_history(user_id);
`;

module.exports = { SCHEMA };