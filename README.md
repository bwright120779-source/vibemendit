# vibemendit
4 layer pipeline code scanner

## Layer 1

Layer 1 is the static, deterministic scan stage exposed by `POST /api/scan`.
It accepts either `{ "content": "...", "path": "file.js" }` or a
`{ "files": [{ "content": "...", "path": "file.ts" }] }` body and returns
`findings`, `advisories`, and parse `errors`. It makes no LLM calls and does
not modify source code.

The parser is `@babel/parser`: it is pure JavaScript, supports both JavaScript
and TypeScript syntax, and does not require native or compiled bindings. This
keeps the scanner suitable for shared hosting environments.

The scanner reports these rules with a file and line location, plain-language
description, and severity:

- `L1-SECRET`: credential-like hardcoded strings assigned to credential-named variables.
- `L1-SQL-INJECTION`: template interpolation or concatenation passed directly to query calls.
- `L1-INPUT-VALIDATION`: request body, query, header, or path data used without a visible check.
- `L1-OPEN-DEBUG-ROUTE`: openly exposed debug, admin, or diagnostic routes.
- `L1-IDOR`: a route uses a request resource ID in a query or response without comparing it to an authenticated user ID. Authentication middleware by itself does not satisfy this check.
- `L1-CORS-WILDCARD`: wildcard CORS middleware or response headers.
- `L1-SERVICE-ROLE`: high-power service-role keys used by a handler without an authorization comparison; this is critical severity.

IDOR detection follows route callbacks through the AST, collects `req.params`
resource IDs, checks whether they reach database-style calls, and separately
looks for a comparison with `req.user`, `req.auth`, or session user IDs. The
input-validation rule remains independent, so one route can receive both
findings.

When Supabase usage is visible, the scanner emits a separate advisory labeled
`worth checking yourself`. It is guidance, not a finding: RLS policies are
database configuration and are not verified from pasted code. The advisory
points users to Supabase Security Advisor or:

```sql
SELECT * FROM pg_policies WHERE qual = 'true';
```

Run the mandatory Layer 1 test set from the repository root:

```bash
npm test
```

## Credit Bridge Environment

Set this required environment variable in Render for credit checks and deduction:

- `INTERNAL_API_SECRET=30a3f8e1ab65fb7828e36b0c40519ad228f6aa35c6a11784d6e8cc20957c337e`

Optional overrides (defaults shown):

- `INTERNAL_API_BASE_URL=https://vibemendit.com/hcgi/api/internal` — base URL for credit-check and credit-deduct bridge endpoints.
- `POCKETBASE_AUTH_BASE_URL=https://vibemendit.com/hcgi` — base URL for PocketBase auth-refresh.

If `INTERNAL_API_SECRET` is absent the `/api/scan` route returns `503` immediately.

### Credit bridge error handling

Each bridge call uses a 10-second timeout and retries once on a transient 5xx
response. If both attempts fail the endpoint returns `502` with a
`{ "error": "..." }` body. Non-JSON upstream responses are handled gracefully
and logged server-side; the client always receives a structured JSON error.

## Local Persistence

The engine uses `better-sqlite3` for its local database. It provides a small,
synchronous SQLite API with transactions, indexes, and constraints that fit
the deterministic cache and scan-history writes. The database is stored at
`data/vibemend.sqlite` by default and can be moved with
`VIBEMEND_DATABASE_PATH`. It belongs only to this engine and is not a copy of
the Horizons PocketBase data.

The schema contains:

- `fix_patterns`: `id`, unique indexed `signature_hash`, nullable
	`fix_template`, `usage_count`, `validated`, `confidence_score`,
	`created_at`, and `updated_at`.
- `scan_history`: `id`, PocketBase `user_id`, `timestamp`, `findings_count`,
	constrained `resolution_source`, and nullable `credits_used`.

The persistence modules are under `apps/api/src/persistence`:

- `signature.js` computes SHA-256 signatures from a finding's rule ID,
	severity, and normalized description. File and line locations do not affect
	the signature, so the same finding pattern can be reused across files.
- `fixPatternCache.js` only returns a non-empty template when `validated = 1`,
	confidence is above `0.5`, and a template exists. Until Layer 3 and Layer 4
	populate the table, real findings correctly return `no cached fix yet`.
- `scanHistory.js` records completed Layer 1 scans as `static-only`.
- `pocketbaseClient.js` is the only cross-project connection point. It uses
	`POCKETBASE_URL`, `POCKETBASE_SERVICE_EMAIL`, and
	`POCKETBASE_SERVICE_PASSWORD` to authenticate as a PocketBase superuser and
	check a requesting user's credit balance. It does not duplicate PocketBase
	user data locally or call PocketBase for scan findings.
