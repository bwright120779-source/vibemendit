const RESOLUTION_SOURCES = new Set(['pattern-matched', 'llm-reasoned', 'mixed', 'static-only']);

function logScan(database, { userId, scanResult, timestamp = new Date().toISOString(), resolutionSource = 'static-only', creditsUsed = null }) {
  if (!userId) throw new Error('userId is required to log scan history');
  if (!RESOLUTION_SOURCES.has(resolutionSource)) throw new Error(`Unsupported resolution source: ${resolutionSource}`);
  const result = database.prepare(`
    INSERT INTO scan_history (user_id, timestamp, findings_count, resolution_source, credits_used)
    VALUES (?, ?, ?, ?, ?)
  `).run(userId, timestamp, scanResult?.findings?.length || 0, resolutionSource, creditsUsed);
  return getScan(database, result.lastInsertRowid);
}

function getScan(database, id) {
  return database.prepare(`
    SELECT id, user_id AS userId, timestamp, findings_count AS findingsCount,
      resolution_source AS resolutionSource, credits_used AS creditsUsed
    FROM scan_history
    WHERE id = ?
  `).get(id);
}

function listScans(database, userId) {
  return database.prepare(`
    SELECT id, user_id AS userId, timestamp, findings_count AS findingsCount,
      resolution_source AS resolutionSource, credits_used AS creditsUsed
    FROM scan_history
    WHERE user_id = ?
    ORDER BY id ASC
  `).all(userId);
}

module.exports = { RESOLUTION_SOURCES, logScan, getScan, listScans };