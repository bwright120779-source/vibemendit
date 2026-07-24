const test = require('node:test');
const assert = require('node:assert/strict');
const { scanSource, RULES } = require('../src/scanner');

const cases = [
  {
    name: 'clean parameterized route',
    code: "app.get('/users', auth, (req, res) => { if (!req.user?.id) return res.sendStatus(401); db.query('select * from users where id = $1', [req.user.id]); });",
    rules: []
  },
  {
    name: 'hardcoded API secret',
    code: "const apiKey = 'sk_live_1234567890abcdef';",
    rules: [RULES.SECRET]
  },
  {
    name: 'hardcoded password',
    code: "const databasePassword = 'prod_password_123456789';",
    rules: [RULES.SECRET]
  },
  {
    name: 'SQL injection in template query',
    code: "app.get('/search', (req, res) => { db.query(`select * from users where name = '${req.query.name}'`); });",
    rules: [RULES.SQL_INJECTION, RULES.INPUT_VALIDATION]
  },
  {
    name: 'SQL injection in concatenated query',
    code: "db.execute('select * from users where id = ' + userId);",
    rules: [RULES.SQL_INJECTION]
  },
  {
    name: 'missing request validation',
    code: "app.post('/profile', (req, res) => { saveProfile(req.body.email); res.sendStatus(204); });",
    rules: [RULES.INPUT_VALIDATION]
  },
  {
    name: 'validated request parameter',
    code: "app.get('/users', (req, res) => { if (!req.params.id) return res.sendStatus(400); const id = parseInt(req.params.id, 10); res.json({ id }); });",
    rules: []
  },
  {
    name: 'open debug route reading environment',
    code: "app.get('/debug/config', (req, res) => res.json(process.env));",
    rules: [RULES.OPEN_ROUTE]
  },
  {
    name: 'open admin data route',
    code: "app.get('/admin/users', (req, res) => db.select('*').from('users').then(res.json));",
    rules: [RULES.OPEN_ROUTE]
  },
  {
    name: 'IDOR with authentication but no ownership check',
    code: "app.get('/invoices/:id', auth, (req, res) => { db.query('select * from invoices where id = $1', [req.params.id]).then(res.json); });",
    rules: [RULES.IDOR, RULES.INPUT_VALIDATION]
  },
  {
    name: 'authorized resource lookup',
    code: "app.get('/invoices/:id', auth, (req, res) => { if (req.params.id !== req.user.id) return res.sendStatus(403); db.query('select * from invoices where id = $1', [req.params.id]); });",
    rules: []
  },
  {
    name: 'wildcard CORS middleware',
    code: "app.use(cors({ origin: '*' }));",
    rules: [RULES.CORS]
  },
  {
    name: 'wildcard CORS response header',
    code: "res.setHeader('Access-Control-Allow-Origin', '*');",
    rules: [RULES.CORS]
  },
  {
    name: 'Supabase service role with no route authorization',
    code: "const { createClient } = require('@supabase/supabase-js'); const SUPABASE_SERVICE_ROLE_KEY = 'eyJservice_role_12345678901234567890'; const supabase = createClient(url, SUPABASE_SERVICE_ROLE_KEY); app.post('/sync', (req, res) => supabase.from('users').select('*').then(res.json));",
    rules: [RULES.SERVICE_ROLE],
    advisory: true
  },
  {
    name: 'service role with login but no ownership check',
    code: "const { createClient } = require('@supabase/supabase-js'); const SERVICE_ROLE_KEY = 'service_role_12345678901234567890'; const admin = createClient(url, SERVICE_ROLE_KEY); app.post('/sync', auth, (req, res) => admin.from('users').select('*').then(res.json));",
    rules: [RULES.SERVICE_ROLE],
    advisory: true
  },
  {
    name: 'unrelated createClient factory',
    code: "const redis = createClient('redis://localhost:6379');",
    rules: [],
    advisory: false
  },
  {
    name: 'unrelated Supabase word in comment and string',
    code: "// Supabase is not used here\nconst note = 'supabase';",
    rules: [],
    advisory: false
  }
];

for (const item of cases) {
  test(item.name, () => {
    const result = scanSource(item.code, `${item.name}.js`);
    const actualRules = [...new Set(result.findings.map((finding) => finding.ruleId))];
    assert.deepEqual(actualRules.sort(), item.rules.sort());
    assert.equal(result.errors.length, 0);
    assert.equal(result.advisories.length > 0, Boolean(item.advisory));
    if (item.advisory) {
      assert.equal(result.findings.some((finding) => finding.ruleId === 'RLS'), false);
      assert.equal(result.advisories[0].label, 'worth checking yourself');
      assert.equal(result.advisories[0].type, 'guidance');
    }
    console.log(`PASS: ${item.name} -> findings [${actualRules.join(', ') || 'none'}], advisories ${result.advisories.length}`);
  });
}

test('POST /api/scan returns structured findings', async () => {
  const { createApp } = require('../src/app');
  const app = createApp({ pocketBase: {
    authenticateUser: async () => ({ id: 'verified-user' }),
    checkUserCredits: async () => ({ hasCredit: true, credits: 1 }),
    deductCredit: async () => ({ deducted: true, credits: 0 })
  } });
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const response = await fetch(`http://127.0.0.1:${server.address().port}/api/scan`, {
    method: 'POST', headers: { authorization: 'Bearer test-token', 'content-type': 'application/json' },
    body: JSON.stringify({ path: 'route.js', content: "app.get('/admin', (req, res) => res.json(process.env));" }),
  });
  const body = await response.json();
  server.close();
  assert.equal(response.status, 200);
  assert.equal(body.findings[0].ruleId, RULES.OPEN_ROUTE);
  console.log(`PASS: POST /api/scan -> HTTP ${response.status}, ${body.findings.length} finding`);
});