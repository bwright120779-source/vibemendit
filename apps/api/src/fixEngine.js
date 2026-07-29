const parser = require('@babel/parser');
const { RULES, scanSource } = require('./scanner');
const { computeSignatureHash } = require('./persistence/signature');
const { lookupCachedFix, storeValidatedFix, demoteCachedFix } = require('./persistence/fixPatternCache');
const { runGeneratedTestInSandbox } = require('./testRunner');

const MAX_FIX_ATTEMPTS = 3;
const TREATMENTS = {
  MECHANICAL: 'mechanical',
  NEEDS_REASONING: 'needs-reasoning',
  NEEDS_USER_INPUT: 'needs-user-input'
};

function classifyFinding(finding) {
  if ([RULES.SECRET, RULES.SQL_INJECTION].includes(finding.ruleId)) return TREATMENTS.MECHANICAL;
  if ([RULES.INPUT_VALIDATION, RULES.IDOR, RULES.SERVICE_ROLE].includes(finding.ruleId)) return TREATMENTS.NEEDS_REASONING;
  return TREATMENTS.NEEDS_USER_INPUT;
}

function parseCandidate(source) {
  return parser.parse(source, { sourceType: 'unambiguous', errorRecovery: false, plugins: ['typescript', 'jsx'] });
}

function lineRegion(source, finding) {
  const lines = source.split(/\r?\n/);
  const index = Math.max(0, (finding.line || 1) - 1);
  return { start: index, end: index, text: lines[index] || '' };
}

function replaceLine(source, finding, replacement) {
  const lines = source.split(/\r?\n/);
  const index = Math.max(0, (finding.line || 1) - 1);
  if (index >= lines.length) throw new Error('finding location is outside the source');
  lines[index] = replacement;
  return lines.join('\n');
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function mechanicalFix(finding, source) {
  const region = lineRegion(source, finding);
  if (finding.ruleId === RULES.SECRET) {
    const match = region.text.match(/\b(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"`])([^'"`]+)\3/);
    if (!match) throw new Error('could not locate the hardcoded credential declaration');
    const envName = match[2].replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^A-Za-z0-9]+/g, '_').toUpperCase();
    const replacement = region.text.slice(0, match.index) + `${match[1]} ${match[2]} = process.env.${envName}` + region.text.slice(match.index + match[0].length);
    return {
      source: replaceLine(source, finding, replacement),
      template: JSON.stringify({ kind: 'mechanical', ruleId: RULES.SECRET }),
      changelogLine: `Moved ${match[2]} from hardcoded code into process.env.${envName}.`
    };
  }
  const driver = source.match(/(?:from|require)\s*\(?\s*['"](?:pg|postgres|postgresql|mysql|mysql2|knex)['"]/i)?.[0]?.toLowerCase();
  if (!driver) throw new Error('database driver is not recognized; query syntax cannot be selected safely');
  const placeholder = /mysql/.test(driver) || /knex/.test(driver) ? '?' : '$';
  const match = region.text.match(/([\w.$]+)\s*\.?(query|execute|raw|run|exec)\s*\((.*)\)/i);
  if (!match) throw new Error('could not locate the database query call');
  const call = match[0];
  const argument = match[3];
  const values = [];
  let queryText = argument;
  queryText = queryText.replace(/\$\{([^}]+)\}/g, (_, value) => { values.push(value.trim()); return placeholder === '?' ? '?' : `$${values.length}`; });
  if (values.length === 0) {
    const pieces = argument.split(/\s*\+\s*/);
    if (pieces.length < 2) throw new Error('could not locate an interpolated query value');
    queryText = pieces[0].replace(/(['"`])$/, '');
    for (const value of pieces.slice(1)) { values.push(value.trim()); queryText += `${placeholder === '?' ? '?' : `$${values.length}`}`; }
  }
  const queryArgs = values.length ? `${queryText}, [${values.join(', ')}]` : queryText;
  const replacement = region.text.replace(call, `${match[1]}.${match[2]}(${queryArgs})`);
  return {
    source: replaceLine(source, finding, replacement),
    template: JSON.stringify({ kind: 'mechanical', ruleId: RULES.SQL_INJECTION }),
    changelogLine: 'Moved user-controlled query values into a parameter array.'
  };
}

function userInputFix(finding, source) {
  const region = lineRegion(source, finding);
  if (finding.ruleId === RULES.CORS) {
    const candidate = replaceLine(source, finding, region.text.replace(/(['"])\*\1/, 'process.env.ALLOWED_ORIGIN'));
    parseCandidate(candidate);
    return { source: candidate, changelogLine: 'Replaced the wildcard CORS origin with process.env.ALLOWED_ORIGIN.', suggestion: 'Confirm the allowed origin before deploying.' };
  }
  if (finding.ruleId === RULES.OPEN_ROUTE) {
    const candidate = replaceLine(source, finding, `if (process.env.NODE_ENV !== 'production') { ${region.text.trim()} }`);
    parseCandidate(candidate);
    return { source: candidate, changelogLine: 'Gated the debug route so it is available only outside production.', suggestion: 'Confirm whether this route should be gated or deleted.' };
  }
  throw new Error('no conservative default is available for this finding');
}

function findingKey(finding) {
  return `${finding.ruleId}|${finding.file}|${finding.description}`;
}

function validateCandidate({ originalFindings, target, source, file }) {
  try { parseCandidate(source); } catch (error) { return { valid: false, reason: `the previous fix did not parse: ${error.message}` }; }
  const after = scanSource(source, file);
  if (after.errors.length) return { valid: false, reason: `the patched source could not be scanned: ${after.errors[0].message}` };
  if (after.findings.some((finding) => findingKey(finding) === findingKey(target))) return { valid: false, reason: 'the flagged issue is still present' };
  const beforeKeys = new Set(originalFindings.map(findingKey));
  const introduced = after.findings.find((finding) => !beforeKeys.has(findingKey(finding)));
  if (introduced) return { valid: false, reason: `this introduced a new finding: ${introduced.ruleId} (${introduced.description})` };
  return { valid: true, reason: null };
}

async function verifyGeneratedTest({ llmClient, finding, file, fixedSource, changelogLine }) {
  if (typeof llmClient?.generateTest !== 'function') return {};

  let testCode;
  try {
    const generated = await llmClient.generateTest({
      ruleId: finding.ruleId,
      description: finding.description,
      file,
      fixedSource,
      changelogLine
    });
    testCode = generated?.testCode;
  } catch (error) {
    return { testStatus: 'execution_error' };
  }

  if (typeof testCode !== 'string' || !testCode.trim()) return { testStatus: 'execution_error' };
  try {
    parseCandidate(testCode);
  } catch (error) {
    return { testStatus: 'parse_failed' };
  }

  let execution;
  try {
    execution = await runGeneratedTestInSandbox({ fixedSource, testCode });
  } catch (error) {
    return { testStatus: 'execution_error' };
  }
  if (execution.status === 'passed') return { testStatus: 'verified_passing', testCode };
  if (execution.status === 'failed') return { testStatus: 'execution_failed' };
  return { testStatus: 'execution_error' };
}

async function resolveFinding({ finding, source, file, originalFindings, database, llmClient }) {
  const treatment = classifyFinding(finding);
  const signatureHash = computeSignatureHash(finding);
  if (treatment === TREATMENTS.NEEDS_USER_INPUT) {
    let candidate;
    try {
      candidate = userInputFix(finding, source);
    } catch (error) {
      return { finding, status: 'needs manual review', source: 'static-only', signatureHash, attempts: 1, validation: [error.message] };
    }
    return { finding, status: 'needs your input', source: 'static-only', signatureHash, fix: candidate.source, changelogLine: candidate.changelogLine, suggestion: candidate.suggestion, attempts: 1 };
  }
  if (treatment === TREATMENTS.MECHANICAL) {
    let candidate;
    try {
      candidate = mechanicalFix(finding, source);
    } catch (error) {
      return { finding, status: 'needs manual review', source: 'static-only', signatureHash, attempts: 1, validation: [error.message] };
    }
    const validation = validateCandidate({ originalFindings, target: finding, source: candidate.source, file });
    if (!validation.valid) return { finding, status: 'needs manual review', source: 'static-only', signatureHash, attempts: 1, validation: [validation.reason] };
    storeValidatedFix(database, signatureHash, candidate.template);
    const testResult = await verifyGeneratedTest({ llmClient, finding, file, fixedSource: candidate.source, changelogLine: candidate.changelogLine });
    return { finding, status: 'fixed', source: 'pattern-matched', signatureHash, fix: candidate.source, changelogLine: candidate.changelogLine, attempts: 1, ...testResult };
  }

  let cached = lookupCachedFix(database, signatureHash);
  let previousValidation = null;
  for (let attempt = 1; attempt <= MAX_FIX_ATTEMPTS; attempt += 1) {
    let candidate;
    if (cached.found) {
      try {
        const template = JSON.parse(cached.fixTemplate);
        if (template.kind === 'mechanical') candidate = mechanicalFix(finding, source);
        else {
          const region = lineRegion(source, finding);
          if (template.kind === 'line') {
            if (region.text !== template.original) throw new Error('cached region does not match this source');
            candidate = { source: replaceLine(source, finding, template.replacement), changelogLine: 'Applied a previously validated security fix.' };
          } else {
            const replacement = region.text.replace(new RegExp(template.pattern), template.replacement);
            candidate = { source: replaceLine(source, finding, replacement), changelogLine: 'Applied a previously validated security fix.' };
          }
        }
      } catch (error) { previousValidation = `the cached fix could not be applied: ${error.message}`; }
    }
    if (!candidate) {
      try {
        const response = await llmClient.generateFix({ ruleId: finding.ruleId, description: finding.description, file, codeRegion: lineRegion(source, finding).text, attempt, previousValidation });
        candidate = { source: replaceLine(source, finding, response.fixedCodeRegion), changelogLine: response.changelogLine };
      } catch (error) { previousValidation = `fix generation failed: ${error.message}`; }
    }
    if (candidate) {
      const validation = validateCandidate({ originalFindings, target: finding, source: candidate.source, file });
      if (validation.valid) {
        if (!cached.found) storeValidatedFix(database, signatureHash, JSON.stringify(candidate.template || { kind: 'line', original: lineRegion(source, finding).text, replacement: candidate.source.split(/\r?\n/)[finding.line - 1] }));
        const testResult = await verifyGeneratedTest({ llmClient, finding, file, fixedSource: candidate.source, changelogLine: candidate.changelogLine });
        return { finding, status: 'fixed', source: cached.found ? 'pattern-matched' : 'llm-reasoned', signatureHash, fix: candidate.source, changelogLine: candidate.changelogLine, attempts: attempt, ...testResult };
      }
      previousValidation = validation.reason;
      if (cached.found) { demoteCachedFix(database, signatureHash); cached = { found: false, signatureHash }; }
    }
  }
  return { finding, status: 'needs manual review', source: 'llm-reasoned', signatureHash, attempts: MAX_FIX_ATTEMPTS, validation: [previousValidation] };
}

async function resolveScan({ files, scanResult, database, llmClient }) {
  const resolutions = [];
  for (const file of files) {
    const originalFindings = scanResult.findings.filter((finding) => finding.file === (file.path || 'snippet.js'));
    for (const finding of originalFindings) resolutions.push(await resolveFinding({ finding, source: file.content || '', file: file.path || 'snippet.js', originalFindings, database, llmClient }));
  }
  return resolutions;
}

module.exports = { MAX_FIX_ATTEMPTS, TREATMENTS, classifyFinding, parseCandidate, validateCandidate, resolveFinding, resolveScan };