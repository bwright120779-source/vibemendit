const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');
const { createDatabase } = require('../src/persistence/database');

function startApp(options) {
  const app = createApp({ database: createDatabase(':memory:'), ...options });
  const server = app.listen(0);
  return new Promise((resolve) => server.once('listening', () => resolve(server)));
}

async function scan(server, body = {}) {
  return fetch(`http://127.0.0.1:${server.address().port}/api/scan`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(body.token ? { authorization: `Bearer ${body.token}` } : {}) },
    body: JSON.stringify(body.payload || {})
  });
}

function pocketBase(overrides = {}) {
  return {
    authenticateUser: async () => ({ id: 'verified-user' }),
    checkUserCredits: async () => ({ hasCredit: true, credits: 1 }),
    deductCredit: async () => ({ deducted: true, credits: 0 }),
    ...overrides
  };
}

test('missing Authorization is rejected before scan logic runs', async () => {
  let scanCalls = 0;
  const server = await startApp({
    pocketBase: pocketBase(),
    scanFilesImpl: () => { scanCalls += 1; throw new Error('must not scan'); }
  });
  const response = await scan(server);
  server.close();
  assert.equal(response.status, 401);
  assert.equal(scanCalls, 0);
});

test('invalid or expired token is rejected before scan logic runs', async () => {
  let scanCalls = 0;
  const server = await startApp({
    pocketBase: pocketBase({ authenticateUser: async () => { throw new Error('expired'); } }),
    scanFilesImpl: () => { scanCalls += 1; throw new Error('must not scan'); }
  });
  const response = await scan(server, { token: 'expired-token' });
  server.close();
  assert.equal(response.status, 401);
  assert.equal(scanCalls, 0);
});

test('verified identity controls credit check and deduction, ignoring body userId', async () => {
  const checked = [];
  const deducted = [];
  let scanCalls = 0;
  const server = await startApp({
    pocketBase: pocketBase({
      checkUserCredits: async (userId) => { checked.push(userId); return { hasCredit: true, credits: 1 }; },
      deductCredit: async (userId) => { deducted.push(userId); return { deducted: true, credits: 0 }; }
    }),
    scanFilesImpl: () => { scanCalls += 1; return { findings: [], advisories: [], errors: [] }; },
    resolveScanImpl: async () => []
  });
  const response = await scan(server, { token: 'valid-token', payload: { userId: 'attacker-chosen-user' } });
  server.close();
  assert.equal(response.status, 200);
  assert.deepEqual(checked, ['verified-user']);
  assert.deepEqual(deducted, ['verified-user']);
  assert.equal(scanCalls, 1);
});

test('zero credits rejects before scan logic or LLM work', async () => {
  let scanCalls = 0;
  let llmCalls = 0;
  const server = await startApp({
    pocketBase: pocketBase({ checkUserCredits: async () => ({ hasCredit: false, credits: 0 }) }),
    llmClient: { generateFix: async () => { llmCalls += 1; throw new Error('must not call LLM'); } },
    scanFilesImpl: () => { scanCalls += 1; throw new Error('must not scan'); }
  });
  const response = await scan(server, { token: 'valid-token', payload: { content: 'const apiKey = 1;' } });
  const body = await response.json();
  server.close();
  assert.equal(response.status, 402);
  assert.match(body.error, /out of credits/);
  assert.equal(scanCalls, 0);
  assert.equal(llmCalls, 0);
});

test('a completed scan with manual review still deducts exactly one credit', async () => {
  let deductions = 0;
  const server = await startApp({
    pocketBase: pocketBase({ deductCredit: async () => { deductions += 1; return { deducted: true, credits: 0 }; } }),
    scanFilesImpl: () => ({ findings: [{ ruleId: 'L1-INPUT-VALIDATION', file: 'fixture.js', line: 1, description: 'needs review', severity: 'medium' }], advisories: [], errors: [] }),
    resolveScanImpl: async () => [{ status: 'needs manual review', source: 'llm-reasoned' }]
  });
  const response = await scan(server, { token: 'valid-token' });
  server.close();
  assert.equal(response.status, 200);
  assert.equal(deductions, 1);
});

test('a post-scan 402 deduction result returns out-of-credits response', async () => {
  let scanCalls = 0;
  const server = await startApp({
    pocketBase: pocketBase({
      deductCredit: async () => ({ deducted: false, reason: 'insufficient_credits', credits: 0 })
    }),
    scanFilesImpl: () => {
      scanCalls += 1;
      return { findings: [], advisories: [], errors: [] };
    },
    resolveScanImpl: async () => []
  });

  const response = await scan(server, { token: 'valid-token' });
  const body = await response.json();
  server.close();

  assert.equal(response.status, 402);
  assert.match(body.error, /out of credits/);
  assert.equal(scanCalls, 1);
});

test('a scan failure does not deduct a credit', async () => {
  let deductions = 0;
  const server = await startApp({
    pocketBase: pocketBase({ deductCredit: async () => { deductions += 1; return { deducted: true, credits: 0 }; } }),
    scanFilesImpl: () => { throw new Error('scan failed'); }
  });
  const response = await scan(server, { token: 'valid-token' });
  server.close();
  assert.equal(response.status, 500);
  assert.equal(deductions, 0);
});

test('allowed origin is accepted and request proceeds to auth checks', async () => {
  const server = await startApp({ pocketBase: pocketBase() });
  const response = await fetch(`http://127.0.0.1:${server.address().port}/api/scan`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://vibemendit.com' },
    body: JSON.stringify({})
  });
  server.close();
  assert.equal(response.status, 401);
  assert.equal(response.headers.get('access-control-allow-origin'), 'https://vibemendit.com');
});

test('disallowed origin is rejected before auth checks', async () => {
  let scanCalls = 0;
  const server = await startApp({
    pocketBase: pocketBase(),
    scanFilesImpl: () => { scanCalls += 1; return { findings: [], advisories: [], errors: [] }; }
  });
  const response = await fetch(`http://127.0.0.1:${server.address().port}/api/scan`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://evil.example.com' },
    body: JSON.stringify({})
  });
  const body = await response.json();
  server.close();
  assert.equal(response.status, 403);
  assert.match(body.error, /Origin is not allowed/);
  assert.equal(scanCalls, 0);
});