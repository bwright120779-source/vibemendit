const BRIDGE_TIMEOUT_MS = 10000;
const BRIDGE_MAX_RETRIES = 1;

function getBridgeConfig(env = process.env) {
  return {
    internalApiBaseUrl: env.INTERNAL_API_BASE_URL || 'https://vibemendit.com/hcgi/api/internal',
    internalApiSecret: env.INTERNAL_API_SECRET,
    authBaseUrl: env.POCKETBASE_AUTH_BASE_URL || env.INTERNAL_AUTH_BASE_URL || 'https://vibemendit.com/hcgi'
  };
}

function validateBridgeConfig(config) {
  if (!config.internalApiSecret) {
    throw new Error('Credit bridge requires INTERNAL_API_SECRET');
  }
  if (!config.authBaseUrl) {
    throw new Error('User authentication requires POCKETBASE_AUTH_BASE_URL or INTERNAL_AUTH_BASE_URL');
  }
}

async function fetchWithTimeout(fetchImpl, url, options, timeoutMs = BRIDGE_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchWithRetry(fetchImpl, url, options, { timeoutMs = BRIDGE_TIMEOUT_MS, maxRetries = BRIDGE_MAX_RETRIES } = {}) {
  let lastError;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      const response = await fetchWithTimeout(fetchImpl, url, options, timeoutMs);
      // Retry on 5xx transient errors (but not on the last attempt)
      if (response.status >= 500 && attempt < maxRetries) {
        // Read and discard body to free connection before retry
        try { await response.text(); } catch { /* ignore */ }
        lastError = new Error(`Credit bridge responded with HTTP ${response.status}`);
        continue;
      }
      return response;
    } catch (err) {
      lastError = err;
      if (attempt < maxRetries && err.name !== 'AbortError') continue;
      throw err.name === 'AbortError'
        ? new Error('Credit bridge request timed out')
        : err;
    }
  }
  throw lastError;
}

async function parseJsonSafe(response) {
  if (typeof response.json === 'function') {
    try {
      return await response.json();
    } catch {
      return {};
    }
  }
  try {
    const rawText = await response.text();
    return JSON.parse(rawText);
  } catch {
    return {};
  }
}

function createPocketBaseClient({ config = getBridgeConfig(), fetchImpl = fetch } = {}) {
  validateBridgeConfig(config);

  async function checkUserCredits(userId) {
    if (!userId) throw new Error('userId is required for a PocketBase credit check');
    let response;
    try {
      response = await fetchWithRetry(fetchImpl, `${config.internalApiBaseUrl}/credit-check`, {
        method: 'POST',
        headers: {
          'x-internal-secret': config.internalApiSecret,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ userId })
      });
    } catch (err) {
      console.error('[credit-bridge] credit-check network error:', err.message);
      throw new Error(`Credit bridge lookup unavailable: ${err.message}`);
    }
    if (!response.ok) {
      const body = await parseJsonSafe(response);
      console.error(`[credit-bridge] credit-check HTTP ${response.status}:`, JSON.stringify(body));
      throw new Error(`Credit bridge lookup failed with HTTP ${response.status}`);
    }
    const payload = await parseJsonSafe(response);
    const credits = Number(payload.credits ?? 0);
    return { userId, credits, hasCredit: credits > 0 };
  }

  async function deductCredit(userId) {
    if (!userId) throw new Error('userId is required for a PocketBase credit deduction');
    let response;
    try {
      response = await fetchWithRetry(fetchImpl, `${config.internalApiBaseUrl}/credit-deduct`, {
        method: 'POST',
        headers: {
          'x-internal-secret': config.internalApiSecret,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ userId })
      });
    } catch (err) {
      console.error('[credit-bridge] credit-deduct network error:', err.message);
      throw new Error(`Credit bridge deduction unavailable: ${err.message}`);
    }
    if (response.status === 402) {
      const payload = await parseJsonSafe(response);
      const result = { userId, deducted: false, reason: 'insufficient_credits' };
      if (payload.credits !== undefined && payload.credits !== null) {
        result.credits = Number(payload.credits);
      }
      return result;
    }
    if (!response.ok) {
      const body = await parseJsonSafe(response);
      console.error(`[credit-bridge] credit-deduct HTTP ${response.status}:`, JSON.stringify(body));
      throw new Error(`Credit bridge deduction failed with HTTP ${response.status}`);
    }
    const payload = await parseJsonSafe(response);
    const credits = Number(payload.credits ?? 0);
    return { userId, credits, deducted: true };
  }

  async function authenticateUser(token) {
    if (!token) throw new Error('****** is required');
    let response;
    try {
      response = await fetchWithTimeout(fetchImpl, `${config.authBaseUrl}/api/collections/users/auth-refresh`, {
        method: 'POST',
        headers: { Authorization: token, 'content-type': 'application/json' }
      });
    } catch (err) {
      throw err.name === 'AbortError'
        ? new Error('PocketBase user authentication timed out')
        : err;
    }
    if (!response.ok) throw new Error(`PocketBase user authentication failed with HTTP ${response.status}`);
    const payload = await parseJsonSafe(response);
    const user = payload.record || payload.user;
    if (!user?.id) throw new Error('PocketBase user authentication returned no user id');
    return { id: user.id, record: user, token: payload.token };
  }

  return { checkUserCredits, deductCredit, authenticateUser };
}

module.exports = { createPocketBaseClient, getBridgeConfig };
