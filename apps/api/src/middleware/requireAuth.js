function requireAuth({ pocketBase }) {
  return async function authenticationMiddleware(req, res, next) {
    const header = req.get('authorization') || '';
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match) return res.status(401).json({ error: 'Authentication required' });
    if (!pocketBase?.authenticateUser) return res.status(503).json({ error: 'Authentication is not configured' });
    try {
      const user = await pocketBase.authenticateUser(`Bearer ${match[1]}`);
      req.user = { id: user.id };
      return next();
    } catch (error) {
      return res.status(401).json({ error: 'Invalid or expired authentication token' });
    }
  };
}

module.exports = { requireAuth };