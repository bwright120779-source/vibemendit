const test = require('node:test');
const assert = require('node:assert/strict');
const { scanSource } = require('../src/scanner');
const { createDatabase } = require('../src/persistence/database');
const { computeSignatureHash } = require('../src/persistence/signature');
const { lookupCachedFix } = require('../src/persistence/fixPatternCache');
const { resolveFinding } = require('../src/fixEngine');
const { SANDBOX_TIMEOUT_MS } = require('../src/testRunner');

function database() {
  return createDatabase(':memory:');
}

async function resolve(source, llmClient = { generateFix: async () => ({ fixedCodeRegion: source, changelogLine: 'stub' }) }) {
  const file = 'fixture.js';
  const scanResult = scanSource(source, file);
  const finding = scanResult.findings[0];
  return { finding, scanResult, result: await resolveFinding({ finding, source, file, originalFindings: scanResult.findings, database: database(), llmClient }) };
}

test('mechanical secret fix is applied and cached as validated', async () => {
  const db = database();
  const source = "const apiKey = 'sk_live_1234567890abcdef';";
  const scanResult = scanSource(source, 'secret.js');
  const finding = scanResult.findings[0];
  const result = await resolveFinding({ finding, source, file: 'secret.js', originalFindings: scanResult.findings, database: db, llmClient: { generateFix: async () => { throw new Error('must not call LLM'); } } });
  const cached = lookupCachedFix(db, computeSignatureHash(finding));
  assert.equal(result.status, 'fixed');
  assert.match(result.fix, /process\.env\.API_KEY/);
  assert.equal(cached.found, true);
  assert.equal(cached.confidenceScore, 1);
  db.close();
});

test('a mechanical fix generated test executes and reports verified_passing', async () => {
  const source = "const apiKey = 'sk_live_1234567890abcdef';";
  const scanResult = scanSource(source, 'secret.js');
  const finding = scanResult.findings[0];
  const result = await resolveFinding({
    finding,
    source,
    file: 'secret.js',
    originalFindings: scanResult.findings,
    database: database(),
    llmClient: {
      generateFix: async () => { throw new Error('must not call LLM'); },
      generateTest: async () => ({
        testCode: [
          "const test = require('node:test');",
          "const assert = require('node:assert/strict');",
          "test('loads fixed source', () => {",
          "  assert.doesNotThrow(() => require('./fixed.js'));",
          '});'
        ].join('\n')
      })
    }
  });

  assert.equal(result.status, 'fixed');
  assert.equal(result.testStatus, 'verified_passing');
  assert.match(result.testCode, /loads fixed source/);
});

test('a failing generated test is excluded from the response', async () => {
  const source = "const apiKey = 'sk_live_1234567890abcdef';";
  const scanResult = scanSource(source, 'secret.js');
  const finding = scanResult.findings[0];
  const result = await resolveFinding({
    finding,
    source,
    file: 'secret.js',
    originalFindings: scanResult.findings,
    database: database(),
    llmClient: {
      generateFix: async () => { throw new Error('must not call LLM'); },
      generateTest: async () => ({
        testCode: [
          "const test = require('node:test');",
          "const assert = require('node:assert/strict');",
          "test('fails intentionally', () => {",
          '  assert.equal(1, 2);',
          '});'
        ].join('\n')
      })
    }
  });

  assert.equal(result.status, 'fixed');
  assert.equal(result.testStatus, 'execution_failed');
  assert.equal('testCode' in result, false);
});

test('a hanging generated test times out and is excluded from the response', async () => {
  const source = "const apiKey = 'sk_live_1234567890abcdef';";
  const scanResult = scanSource(source, 'secret.js');
  const finding = scanResult.findings[0];
  const started = Date.now();
  const result = await resolveFinding({
    finding,
    source,
    file: 'secret.js',
    originalFindings: scanResult.findings,
    database: database(),
    llmClient: {
      generateFix: async () => { throw new Error('must not call LLM'); },
      generateTest: async () => ({
        testCode: [
          "const test = require('node:test');",
          "test('hangs forever', () => {",
          '  while (true) {}',
          '});'
        ].join('\n')
      })
    }
  });
  const elapsedMs = Date.now() - started;

  assert.equal(result.status, 'fixed');
  assert.equal(result.testStatus, 'execution_error');
  assert.equal('testCode' in result, false);
  assert.ok(elapsedMs >= SANDBOX_TIMEOUT_MS - 500);
  assert.ok(elapsedMs < SANDBOX_TIMEOUT_MS + 3000);
});

test('sandboxed generated tests cannot read parent environment variables', async () => {
  const source = "const apiKey = 'sk_live_1234567890abcdef';";
  const scanResult = scanSource(source, 'secret.js');
  const finding = scanResult.findings[0];
  process.env.VIBEMEND_SANDBOX_SENTINEL = 'visible-outside-sandbox';

  try {
    const result = await resolveFinding({
      finding,
      source,
      file: 'secret.js',
      originalFindings: scanResult.findings,
      database: database(),
      llmClient: {
        generateFix: async () => { throw new Error('must not call LLM'); },
        generateTest: async () => ({
          testCode: [
            "const test = require('node:test');",
            "const assert = require('node:assert/strict');",
            "test('env is stripped', () => {",
            "  assert.equal(process.env.VIBEMEND_SANDBOX_SENTINEL, undefined);",
            '});'
          ].join('\n')
        })
      }
    });

    assert.equal(result.status, 'fixed');
    assert.equal(result.testStatus, 'verified_passing');
    assert.match(result.testCode, /env is stripped/);
  } finally {
    delete process.env.VIBEMEND_SANDBOX_SENTINEL;
  }
});

test('negative control: a generated test that expects env leakage is not verified_passing', async () => {
  const source = "const apiKey = 'sk_live_1234567890abcdef';";
  const scanResult = scanSource(source, 'secret.js');
  const finding = scanResult.findings[0];
  process.env.VIBEMEND_SANDBOX_SENTINEL = 'visible-outside-sandbox';

  try {
    const result = await resolveFinding({
      finding,
      source,
      file: 'secret.js',
      originalFindings: scanResult.findings,
      database: database(),
      llmClient: {
        generateFix: async () => { throw new Error('must not call LLM'); },
        generateTest: async () => ({
          testCode: [
            "const test = require('node:test');",
            "const assert = require('node:assert/strict');",
            "test('env leaks (negative control expectation)', () => {",
            "  assert.equal(process.env.VIBEMEND_SANDBOX_SENTINEL, 'visible-outside-sandbox');",
            '});'
          ].join('\n')
        })
      }
    });

    assert.equal(result.status, 'fixed');
    assert.notEqual(result.testStatus, 'verified_passing');
    assert.equal('testCode' in result, false);
  } finally {
    delete process.env.VIBEMEND_SANDBOX_SENTINEL;
  }
});

test('a malformed secret finding returns manual review instead of throwing', async () => {
  const source = 'const apiKey = getSecret();';
  const finding = { ruleId: 'L1-SECRET', file: 'fixture.js', line: 1, description: 'A credential-like value is hardcoded here.', severity: 'high' };
  const result = await resolveFinding({ finding, source, file: finding.file, originalFindings: [finding], database: database(), llmClient: { generateFix: async () => { throw new Error('must not call LLM'); } } });
  assert.equal(result.status, 'needs manual review');
  assert.deepEqual(result.validation, ['could not locate the hardcoded credential declaration']);
  assert.equal(result.attempts, 1);
});

test('an unknown SQL driver returns manual review instead of throwing', async () => {
  const source = "db.query(`select * from users where id = '${userId}'`);";
  const scanResult = scanSource(source, 'fixture.js');
  const finding = scanResult.findings[0];
  const result = await resolveFinding({ finding, source, file: finding.file, originalFindings: scanResult.findings, database: database(), llmClient: { generateFix: async () => { throw new Error('must not call LLM'); } } });
  assert.equal(result.status, 'needs manual review');
  assert.deepEqual(result.validation, ['database driver is not recognized; query syntax cannot be selected safely']);
  assert.equal(result.attempts, 1);
});

test('needs-reasoning finding uses a mocked LLM response', async () => {
  const source = "app.post('/profile', (req, res) => { saveProfile(req.body.email); });";
  const fixed = "app.post('/profile', (req, res) => { if (!req.body.email) return res.sendStatus(400); saveProfile(req.body.email); });";
  let calls = 0;
  const { result } = await resolve(source, { generateFix: async () => { calls += 1; return { fixedCodeRegion: fixed, changelogLine: 'Added a required email check.' }; } });
  assert.equal(result.status, 'fixed');
  assert.equal(result.source, 'llm-reasoned');
  assert.equal(calls, 1);
  assert.equal(result.changelogLine, 'Added a required email check.');
});

test('a parse-invalid response retries with validation feedback', async () => {
  const source = "app.post('/profile', (req, res) => { saveProfile(req.body.email); });";
  const fixed = "app.post('/profile', (req, res) => { if (!req.body.email) return res.sendStatus(400); saveProfile(req.body.email); });";
  let calls = 0;
  const { result } = await resolve(source, { generateFix: async () => {
    calls += 1;
    return calls === 1
      ? { fixedCodeRegion: "app.post('/profile', (req, res) => {", changelogLine: 'broken' }
      : { fixedCodeRegion: fixed, changelogLine: 'Added a required email check.' };
  } });
  assert.equal(result.status, 'fixed');
  assert.equal(result.attempts, 2);
  assert.equal(calls, 2);
});

test('a new finding causes a retry', async () => {
  const source = "app.post('/profile', (req, res) => { saveProfile(req.body.email); });";
  const introduced = "const apiKey = 'sk_live_1234567890abcdef'; app.post('/profile', (req, res) => { if (!req.body.email) return res.sendStatus(400); saveProfile(req.body.email); });";
  const fixed = "app.post('/profile', (req, res) => { if (!req.body.email) return res.sendStatus(400); saveProfile(req.body.email); });";
  let calls = 0;
  const { result } = await resolve(source, { generateFix: async () => {
    calls += 1;
    return { fixedCodeRegion: calls === 1 ? introduced : fixed, changelogLine: 'Added a required email check.' };
  } });
  assert.equal(result.status, 'fixed');
  assert.equal(result.attempts, 2);
  assert.equal(calls, 2);
});

test('three failed attempts return needs manual review', async () => {
  const source = "app.post('/profile', (req, res) => { saveProfile(req.body.email); });";
  let calls = 0;
  const { result } = await resolve(source, { generateFix: async () => { calls += 1; return { fixedCodeRegion: "app.post('/profile', (req, res) => {", changelogLine: 'broken' }; } });
  assert.equal(result.status, 'needs manual review');
  assert.equal(result.attempts, 3);
  assert.equal(calls, 3);
});

test('CORS wildcard returns needs your input with a conservative suggestion', async () => {
  const source = "app.use(cors({ origin: '*' }));";
  const { result } = await resolve(source);
  assert.equal(result.status, 'needs your input');
  assert.match(result.fix, /process\.env\.ALLOWED_ORIGIN/);
  assert.match(result.suggestion, /Confirm/);
});

test('an unsupported user-input treatment returns manual review instead of throwing', async () => {
  const finding = { ruleId: 'L1-UNSUPPORTED', file: 'fixture.js', line: 1, description: 'Unsupported finding', severity: 'medium' };
  const result = await resolveFinding({ finding, source: 'const value = 1;', file: finding.file, originalFindings: [finding], database: database(), llmClient: { generateFix: async () => { throw new Error('must not call LLM'); } } });
  assert.equal(result.status, 'needs manual review');
  assert.deepEqual(result.validation, ['no conservative default is available for this finding']);
  assert.equal(result.attempts, 1);
});
