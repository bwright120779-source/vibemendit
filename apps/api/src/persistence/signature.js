const crypto = require('node:crypto');

function normalizeDescription(description = '') {
  return description
    .toLowerCase()
    .replace(/['"`][^'"`]*['"`]/g, '<value>')
    .replace(/\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*/g, '<path>')
    .replace(/\b(file|line)\s*[:=]?\s*\d+\b/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function signatureInput(finding) {
  return {
    ruleId: finding.ruleId,
    severity: finding.severity || 'medium',
    description: normalizeDescription(finding.description)
  };
}

function computeSignatureHash(finding) {
  const canonical = JSON.stringify(signatureInput(finding));
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

module.exports = { computeSignatureHash, normalizeDescription, signatureInput };