function getPocketBaseConfig(env = process.env) {
  return {
    url: env.POCKETBASE_URL,
    email: env.POCKETBASE_SERVICE_EMAIL,
    password: env.POCKETBASE_SERVICE_PASSWORD
  };
}

function createPocketBaseClient({ config = getPocketBaseConfig(), fetchImpl = fetch } = {}) {
  if (!config.url || !config.email || !config.password) {
    throw new Error('PocketBase credit checks require POCKETBASE_URL, POCKETBASE_SERVICE_EMAIL, and POCKETBASE_SERVICE_PASSWORD');
  }

  async function authenticate() {
    const response = await fetchImpl(`${config.url}/api/collections/_superusers/auth-with-password`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identity: config.email, password: config.password })
    });
    if (!response.ok) throw new Error(`PocketBase authentication failed with HTTP ${response.status}`);
    return response.json();
  }

  async function checkUserCredits(userId) {
    if (!userId) throw new Error('userId is required for a PocketBase credit check');
    const auth = await authenticate();
    const response = await fetchImpl(`${config.url}/api/collections/users/records/${encodeURIComponent(userId)}`, {
      headers: { Authorization: auth.token }
    });
    if (!response.ok) throw new Error(`PocketBase credit lookup failed with HTTP ${response.status}`);
    const user = await response.json();
    const credits = Number(user.credits ?? 0);
    return { userId, credits, hasCredit: credits > 0 };
  }

  async function deductCredit(userId) {
    if (!userId) throw new Error('userId is required for a PocketBase credit deduction');
    const auth = await authenticate();
    const recordUrl = `${config.url}/api/collections/users/records/${encodeURIComponent(userId)}`;
    const currentResponse = await fetchImpl(recordUrl, {
      headers: { Authorization: auth.token }
    });
    if (!currentResponse.ok) throw new Error(`PocketBase credit lookup failed with HTTP ${currentResponse.status}`);
    const user = await currentResponse.json();
    const credits = Number(user.credits ?? 0);
    if (credits <= 0) return { userId, credits, deducted: false };
    const updateResponse = await fetchImpl(recordUrl, {
      method: 'PATCH',
      headers: { Authorization: auth.token, 'content-type': 'application/json' },
      body: JSON.stringify({ credits: credits - 1 })
    });
    if (!updateResponse.ok) throw new Error(`PocketBase credit deduction failed with HTTP ${updateResponse.status}`);
    return { userId, credits: credits - 1, deducted: true };
  }

  async function authenticateUser(token) {
    if (!token) throw new Error('Bearer token is required');
    const response = await fetchImpl(`${config.url}/api/collections/users/auth-refresh`, {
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

module.exports = { createPocketBaseClient, getPocketBaseConfig };