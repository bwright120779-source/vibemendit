const RETIREMENT_THRESHOLD = 0.5;

function lookupCachedFix(database, signatureHash) {
  const row = database.prepare(`
    SELECT signature_hash, fix_template, usage_count, confidence_score
    FROM fix_patterns
    WHERE signature_hash = ?
      AND validated = 1
      AND confidence_score > ?
      AND fix_template IS NOT NULL
      AND length(trim(fix_template)) > 0
  `).get(signatureHash, RETIREMENT_THRESHOLD);

  if (!row) {
    return {
      found: false,
      signatureHash,
      fixTemplate: null,
      message: 'no cached fix yet'
    };
  }

  database.prepare(`
    UPDATE fix_patterns
    SET usage_count = usage_count + 1, updated_at = ?
    WHERE signature_hash = ?
  `).run(new Date().toISOString(), signatureHash);

  return {
    found: true,
    signatureHash: row.signature_hash,
    fixTemplate: row.fix_template,
    usageCount: row.usage_count + 1,
    confidenceScore: row.confidence_score
  };
}

function storeValidatedFix(database, signatureHash, fixTemplate) {
  const timestamp = new Date().toISOString();
  database.prepare(`
    INSERT INTO fix_patterns (signature_hash, fix_template, usage_count, validated, confidence_score, created_at, updated_at)
    VALUES (?, ?, 0, 1, 1.0, ?, ?)
    ON CONFLICT(signature_hash) DO UPDATE SET
      fix_template = excluded.fix_template,
      validated = 1,
      confidence_score = 1.0,
      updated_at = excluded.updated_at
  `).run(signatureHash, fixTemplate, timestamp, timestamp);
}

function demoteCachedFix(database, signatureHash) {
  database.prepare(`
    UPDATE fix_patterns
    SET confidence_score = MAX(0, confidence_score - 0.1), updated_at = ?
    WHERE signature_hash = ? AND usage_count >= 10
  `).run(new Date().toISOString(), signatureHash);
}

module.exports = { RETIREMENT_THRESHOLD, lookupCachedFix, storeValidatedFix, demoteCachedFix };