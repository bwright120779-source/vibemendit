const test = require('node:test');
const assert = require('node:assert/strict');
const { createPocketBaseClient, getBridgeConfig } = require('../src/persistence/pocketbaseClient');

// --- getBridgeConfig ---

test('getBridgeConfig uses INTERNAL_API_SECRET from env', () => {
  const config = getBridgeConfig({ INTERNAL_API_SECRET: 'test-secret' });
  assert.equal(config.internalApiSecret, 'test-secret');
});

test('getBridgeConfig defaults internalApiBaseUrl when not set', () => {
  const config = getBridgeConfig({});
  assert.ok(config.internalApiBaseUrl.startsWith('https://'));
});

// --- createPocketBaseClient validation ---

test('createPocketBaseClient throws when INTERNAL_API_SECRET is missing', () => {
  assert.throws(
    () => createPocketBaseClient({ config: { internalApiBaseUrl: 'https://x', internalApiSecret: undefined, authBaseUrl: 'https://x' } }),
    /INTERNAL_API_SECRET/
  );
});

test('createPocketBaseClient throws when authBaseUrl is missing', () => {
  assert.throws(
    () => createPocketBaseClient({ config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: '' } }),
    /POCKETBASE_AUTH_BASE_URL|INTERNAL_AUTH_BASE_URL/
  );
});

// --- checkUserCredits ---

test('checkUserCredits returns credits on success', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ credits: 3 }) })
  });
  const result = await client.checkUserCredits('user1');
  assert.equal(result.credits, 3);
  assert.equal(result.hasCredit, true);
});

test('checkUserCredits throws structured error on upstream 500', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => ({ ok: false, status: 500, text: async () => '{"error":"internal"}' })
  });
  await assert.rejects(
    () => client.checkUserCredits('user1'),
    /Credit bridge lookup failed with HTTP 500/
  );
});

test('checkUserCredits handles non-JSON upstream body without throwing', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => ({ ok: false, status: 503, text: async () => '<html>Service Unavailable</html>' })
  });
  await assert.rejects(
    () => client.checkUserCredits('user1'),
    /Credit bridge lookup failed with HTTP 503/
  );
});

test('checkUserCredits throws on network/timeout error', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => { throw new Error('ECONNREFUSED'); }
  });
  await assert.rejects(
    () => client.checkUserCredits('user1'),
    /Credit bridge lookup unavailable/
  );
});

// --- deductCredit ---

test('deductCredit returns deducted:true on success', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ credits: 2 }) })
  });
  const result = await client.deductCredit('user1');
  assert.equal(result.deducted, true);
  assert.equal(result.credits, 2);
});

test('deductCredit returns deducted:false with insufficient_credits on 402', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => ({ ok: false, status: 402, text: async () => JSON.stringify({ credits: 0 }) })
  });
  const result = await client.deductCredit('user1');
  assert.equal(result.deducted, false);
  assert.equal(result.reason, 'insufficient_credits');
  assert.equal(result.credits, 0);
});

test('deductCredit throws structured error on upstream 500 (after retry)', async () => {
  let calls = 0;
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => {
      calls += 1;
      return { ok: false, status: 500, text: async () => '{"error":"upstream failure"}' };
    }
  });
  await assert.rejects(
    () => client.deductCredit('user1'),
    /Credit bridge deduction failed with HTTP 500/
  );
  // Should have retried once (2 total attempts)
  assert.equal(calls, 2);
});

test('deductCredit handles non-JSON body from upstream error', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => {
      // First call returns 500, second also 500 (after retry)
      return { ok: false, status: 500, text: async () => '<html>Bad Gateway</html>' };
    }
  });
  await assert.rejects(
    () => client.deductCredit('user1'),
    /Credit bridge deduction failed with HTTP 500/
  );
});

test('deductCredit throws on network error', async () => {
  const client = createPocketBaseClient({
    config: { internalApiBaseUrl: 'https://x', internalApiSecret: 'secret', authBaseUrl: 'https://x' },
    fetchImpl: async () => { const err = new Error('fetch failed'); throw err; }
  });
  await assert.rejects(
    () => client.deductCredit('user1'),
    /Credit bridge deduction unavailable/
  );
});

// --- /api/scan integration: credit bridge failure maps to 502 ---

test('POST /api/scan returns 502 when credit bridge deduction upstream returns 500', async () => {
  const { createApp } = require('../src/app');
  let calls = 0;
  const app = createApp({
    pocketBase: {
      authenticateUser: async () => ({ id: 'user1' }),
      checkUserCredits: async () => ({ hasCredit: true, credits: 1 }),
      deductCredit: async () => {
        calls += 1;
        throw new Error('Credit bridge deduction failed with HTTP 500');
      }
    },
    scanFilesImpl: () => ({ findings: [], advisories: [], errors: [] }),
    resolveScanImpl: async () => []
  });
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const response = await fetch(`http://127.0.0.1:${server.address().port}/api/scan`, {
    method: 'POST',
    headers: { authorization: 'Bearer valid-token', 'content-type': 'application/json' },
    body: JSON.stringify({ content: 'const x = 1;', path: 'test.js' })
  });
  const body = await response.json();
  server.close();
  assert.equal(response.status, 502);
  assert.ok(body.error, 'should have error field');
});
