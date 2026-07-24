const express = require('express');
const { scanFiles } = require('./scanner');
const { resolveScan } = require('./fixEngine');
const { createDatabase } = require('./persistence/database');
const { logScan } = require('./persistence/scanHistory');
const { createLlmClient } = require('./llmClient');
const { createPocketBaseClient, getPocketBaseConfig } = require('./persistence/pocketbaseClient');
const { requireAuth } = require('./middleware/requireAuth');

function createApp({ database = createDatabase(), llmClient = createLlmClient(), pocketBase, scanFilesImpl = scanFiles, resolveScanImpl = resolveScan } = {}) {
  const app = express();
  app.use(express.json({ limit: '5mb' }));

  const configuredPocketBase = pocketBase || (() => {
    const pocketBaseConfig = getPocketBaseConfig();
    return pocketBaseConfig.url && pocketBaseConfig.email && pocketBaseConfig.password
      ? createPocketBaseClient({ config: pocketBaseConfig })
      : null;
  })();

  app.post('/api/scan', requireAuth({ pocketBase: configuredPocketBase }), async (req, res) => {
    if (!configuredPocketBase) return res.status(503).json({ error: 'PocketBase credit checking is not configured' });
    let creditStatus;
    try {
      creditStatus = await configuredPocketBase.checkUserCredits(req.user.id);
    } catch (error) {
      return res.status(502).json({ error: error.message });
    }
    if (!creditStatus.hasCredit) return res.status(402).json({ error: "You're out of credits — top up or upgrade your plan" });

    const files = Array.isArray(req.body?.files)
      ? req.body.files
      : [{ path: req.body?.path || 'snippet.js', content: req.body?.content || '' }];
    let scanResult;
    let outcomes;
    try {
      scanResult = scanFilesImpl(files);
      outcomes = await resolveScanImpl({ files, scanResult, database, llmClient });
    } catch (error) {
      return res.status(500).json({ error: error.message });
    }
    const sources = new Set(outcomes.map((outcome) => outcome.source));
    const resolutionSource = sources.size > 1 ? 'mixed' : [...sources][0] || 'static-only';
    let deduction;
    try {
      deduction = await configuredPocketBase.deductCredit(req.user.id);
    } catch (error) {
      logScan(database, { userId: req.user.id, scanResult, resolutionSource, creditsUsed: 0 });
      return res.status(502).json({ error: error.message });
    }
    if (!deduction.deducted) {
      logScan(database, { userId: req.user.id, scanResult, resolutionSource, creditsUsed: 0 });
      return res.status(409).json({ error: 'Your scan completed, but a credit could not be deducted' });
    }
    logScan(database, { userId: req.user.id, scanResult, resolutionSource, creditsUsed: 1 });
    res.json({ ...scanResult, outcomes });
  });
  return app;
}

const app = createApp();
module.exports = app;
module.exports.createApp = createApp;