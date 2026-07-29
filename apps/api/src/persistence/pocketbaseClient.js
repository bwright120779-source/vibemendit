function getBridgeConfig(env = process.env) {
  return {
    internalApiBaseUrl: env.INTERNAL_API_BASE_URL || 'https://vibemendit.com/hcgi/api/internal',
    internalApiSecret: env.INTERNAL_API_SECRET,
    authBaseUrl: env.POCKETBASE_AUTH_BASE_URL || env.INTERNAL_AUTH_BASE_URL || 'https://vibemendit.com/hcgi'
  };
}

function createPocketBaseClient({ config = getBridgeConfig(), fetchImpl = fetch } = {}) {
  if (!config.internalApiSecret) {
    throw new Error('Credit bridge requires INTERNAL_API_SECRET');
  }
  if (!config.authBaseUrl) {
    throw new Error('User authentication requires POCKETBASE_AUTH_BASE_URL or INTERNAL_AUTH_BASE_URL');
  }

  async function checkUserCredits(userId) {
    if (!userId) throw new Error('userId is required for a PocketBase credit check');
    const response = await fetchImpl(`${config.internalApiBaseUrl}/credit-check`, {
      method: 'POST',
      headers: {
        'x-internal-secret': config.internalApiSecret,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ userId })
    });
    if (!response.ok) throw new Error(`Credit bridge lookup failed with HTTP ${response.status}`);
    const payload = await response.json();
    const credits = Number(payload.credits ?? 0);
    return { userId, credits, hasCredit: credits > 0 };
  }

  async function deductCredit(userId) {
    if (!userId) throw new Error('userId is required for a PocketBase credit deduction');
    const response = await fetchImpl(`${config.internalApiBaseUrl}/credit-deduct`, {
      method: 'POST',
      headers: {
        'x-internal-secret': config.internalApiSecret,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ userId })
    });
    if (response.status === 402) {
      let payload = {};
      try {
        payload = await response.json();
      } catch {
        payload = {};
      }
      const result = { userId, deducted: false, reason: 'insufficient_credits' };
      if (payload.credits !== undefined && payload.credits !== null) {
        result.credits = Number(payload.credits);
      }
      return result;
    }
    if (!response.ok) {
      throw new Error(`Credit bridge deduction failed with HTTP ${response.status}`);
    }
    const payload = await response.json();
    const credits = Number(payload.credits ?? 0);
    return { userId, credits, deducted: true };
  }

  async function authenticateUser(token) {
    if (!token) throw new Error('Bearer token is required');
    const response = await fetchImpl(`${config.authBaseUrl}/api/collections/users/auth-refresh`, {
      method: 'POST',
      headers: { Authorization: token, 'content-type': 'application/json' }
    });
    if (!response.ok) throw new Error(`PocketBase user authentication failed with HTTP ${response.status}`);
    const payload = await response.json();
    const user = payload.record || payload.user;
    if (!user?.id) throw new Error('PocketBase user authentication returned no user id');
    return { id: user.id, record: user, token: payload.token };
  }

  return { checkUserCredits, deductCredit, authenticateUser };
}

module.exports = { createPocketBaseClient, getBridgeConfig };