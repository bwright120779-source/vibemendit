const test = require('node:test');
const assert = require('node:assert/strict');
const { scanSource } = require('../src/scanner');
const { createDatabase } = require('../src/persistence/database');
const { computeSignatureHash } = require('../src/persistence/signature');
const { lookupCachedFix } = require('../src/persistence/fixPatternCache');
const { logScan, listScans } = require('../src/persistence/scanHistory');
const { createPocketBaseClient } = require('../src/persistence/pocketbaseClient');

function createTestDatabase() {
  return createDatabase(':memory:');
}

test('the same Layer 1 finding always produces the same signature hash', () => {
  const finding = scanSource("const apiKey = 'sk_live_1234567890abcdef';", 'one.js').findings[0];
  const equivalentFinding = { ...finding, file: 'another.js', line: 99 };
  assert.equal(computeSignatureHash(finding), computeSignatureHash(equivalentFinding));
});

test('same open debug route shape with different paths produces the same signature hash', () => {
  const debugFinding = scanSource("app.get('/debug/config', (req, res) => res.json(process.env));").findings.find((finding) => finding.ruleId === 'L1-OPEN-DEBUG-ROUTE');
  const adminFinding = scanSource("app.get('/admin/users', (req, res) => res.json(process.env));").findings.find((finding) => finding.ruleId === 'L1-OPEN-DEBUG-ROUTE');
  assert.equal(computeSignatureHash(debugFinding), computeSignatureHash(adminFinding));
});

test('different Layer 1 rules produce different signature hashes', () => {
  const result = scanSource("app.post('/profile', (req, res) => saveProfile(req.body.email));", 'route.js');
  const inputFinding = result.findings[0];
  const secretFinding = scanSource("const apiKey = 'sk_live_1234567890abcdef';", 'secret.js').findings[0];
  assert.notEqual(computeSignatureHash(inputFinding), computeSignatureHash(secretFinding));
});

test('cache lookup returns no cached fix yet for a real Layer 1 finding', () => {
  const database = createTestDatabase();
  const finding = scanSource("const apiKey = 'sk_live_1234567890abcdef';").findings[0];
  const result = lookupCachedFix(database, computeSignatureHash(finding));
  assert.deepEqual(result, {
    found: false,
    signatureHash: result.signatureHash,
    fixTemplate: null,
    message: 'no cached fix yet'
  });
  database.close();
});

test('scan history logging writes and reads back a completed Layer 1 scan', () => {
  const database = createTestDatabase();
  const scanResult = scanSource("const apiKey = 'sk_live_1234567890abcdef';", 'secret.js');
  logScan(database, {
    userId: 'pb-user-123',
    scanResult,
    timestamp: '2026-07-24T12:00:00.000Z'
  });
  assert.deepEqual(listScans(database, 'pb-user-123'), [{
    id: 1,
    userId: 'pb-user-123',
    timestamp: '2026-07-24T12:00:00.000Z',
    findingsCount: 1,
    resolutionSource: 'static-only',
    creditsUsed: null
  }]);
  database.close();
});

test('PocketBase verifies users with auth-refresh and uses bridge endpoints for credits', async () => {
  const requests = [];
  const responses = [
    { ok: true, json: async () => ({ record: { id: 'verified-user' } }) },
    { ok: true, json: async () => ({ userId: 'verified-user', plan: 'free', credits: 3 }) },
    { ok: true, json: async () => ({ userId: 'verified-user', credits: 2 }) }
  ];
  const client = createPocketBaseClient({
    config: {
      authBaseUrl: 'https://auth.test',
      internalApiBaseUrl: 'https://bridge.test/hcgi/api/internal',
      internalApiSecret: 'bridge-secret'
    },
    fetchImpl: async (url, options = {}) => {
      requests.push({ url, options });
      return responses.shift();
    }
  });
  const verified = await client.authenticateUser('Bearer user-token');
  const status = await client.checkUserCredits(verified.id);
  const deducted = await client.deductCredit(verified.id);
  assert.equal(verified.id, 'verified-user');
  assert.deepEqual(status, { userId: 'verified-user', credits: 3, hasCredit: true });
  assert.deepEqual(deducted, { userId: 'verified-user', credits: 2, deducted: true });
  assert.equal(requests[0].url, 'https://auth.test/api/collections/users/auth-refresh');
  assert.equal(requests[0].options.headers.Authorization, 'Bearer user-token');
  assert.equal(requests[1].url, 'https://bridge.test/hcgi/api/internal/credit-check');
  assert.equal(requests[1].options.method, 'POST');
  assert.equal(requests[1].options.headers['x-internal-secret'], 'bridge-secret');
  assert.deepEqual(JSON.parse(requests[1].options.body), { userId: 'verified-user' });
  assert.equal(requests[2].url, 'https://bridge.test/hcgi/api/internal/credit-deduct');
  assert.equal(requests[2].options.method, 'POST');
  assert.equal(requests[2].options.headers['x-internal-secret'], 'bridge-secret');
  assert.deepEqual(JSON.parse(requests[2].options.body), { userId: 'verified-user' });
});

test('PocketBase deduction maps 402 to insufficient credits outcome', async () => {
  const requests = [];
  const client = createPocketBaseClient({
    config: {
      authBaseUrl: 'https://auth.test',
      internalApiBaseUrl: 'https://bridge.test/hcgi/api/internal',
      internalApiSecret: 'bridge-secret'
    },
    fetchImpl: async (url, options = {}) => {
      requests.push({ url, options });
      if (url.endsWith('/credit-deduct')) {
        return {
          ok: false,
          status: 402,
          json: async () => ({ error: 'Insufficient credits', credits: 0 })
        };
      }
      throw new Error('Unexpected URL in test');
    }
  });

  const result = await client.deductCredit('verified-user');
  assert.deepEqual(result, {
    userId: 'verified-user',
    credits: 0,
    deducted: false,
    reason: 'insufficient_credits'
  });
  assert.equal(requests[0].url, 'https://bridge.test/hcgi/api/internal/credit-deduct');
  assert.equal(requests[0].options.method, 'POST');
  assert.equal(requests[0].options.headers['x-internal-secret'], 'bridge-secret');
  assert.deepEqual(JSON.parse(requests[0].options.body), { userId: 'verified-user' });
});

test('PocketBase deduction still throws on 401 bridge failures', async () => {
  const requests = [];
  const client = createPocketBaseClient({
    config: {
      authBaseUrl: 'https://auth.test',
      internalApiBaseUrl: 'https://bridge.test/hcgi/api/internal',
      internalApiSecret: 'bridge-secret'
    },
    fetchImpl: async (url, options = {}) => {
      requests.push({ url, options });
      return {
      ok: false,
      status: 401,
      json: async () => ({ error: 'upstream failure' })
      };
    }
  });

  await assert.rejects(
    () => client.deductCredit('verified-user'),
    /Credit bridge deduction failed with HTTP 401/
  );
  assert.equal(requests[0].url, 'https://bridge.test/hcgi/api/internal/credit-deduct');
  assert.equal(requests[0].options.method, 'POST');
  assert.equal(requests[0].options.headers['x-internal-secret'], 'bridge-secret');
  assert.deepEqual(JSON.parse(requests[0].options.body), { userId: 'verified-user' });
});

test('PocketBase deduction still throws on 500 bridge failures', async () => {
  const requests = [];
  const client = createPocketBaseClient({
    config: {
      authBaseUrl: 'https://auth.test',
      internalApiBaseUrl: 'https://bridge.test/hcgi/api/internal',
      internalApiSecret: 'bridge-secret'
    },
    fetchImpl: async (url, options = {}) => {
      requests.push({ url, options });
      return {
        ok: false,
        status: 500,
        json: async () => ({ error: 'upstream failure' })
      };
    }
  });

  await assert.rejects(
    () => client.deductCredit('verified-user'),
    /Credit bridge deduction failed with HTTP 500/
  );
  assert.equal(requests[0].url, 'https://bridge.test/hcgi/api/internal/credit-deduct');
  assert.equal(requests[0].options.method, 'POST');
  assert.equal(requests[0].options.headers['x-internal-secret'], 'bridge-secret');
  assert.deepEqual(JSON.parse(requests[0].options.body), { userId: 'verified-user' });
});