const express = require('express');
const { analyzeUrl } = require('../utils/urlAnalyzer');
const { analyzeEmail } = require('../utils/emailAnalyzer');
const { checkAllFeeds } = require('../utils/threatIntel');

const router = express.Router();

router.get('/health', (req, res) => {
  res.json({
    ok: true,
    liveFeeds: {
      googleSafeBrowsing: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY),
      virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY),
      customBlocklist: Boolean(process.env.CUSTOM_BLOCKLIST)
    }
  });
});

router.post('/check-url', async (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string' || !url.trim()) {
    return res.status(400).json({ error: 'Provide a "url" string to check.' });
  }

  const local = analyzeUrl(url);
  let liveFeeds = null;

  if (local.valid) {
    try {
      liveFeeds = await checkAllFeeds(local.input.startsWith('http') ? local.input : `http://${local.input}`, local.host);
      if (liveFeeds.anyFlagged) {
        local.score = 100;
        local.verdict = 'critical';
        local.findings.unshift({
          severity: 'critical',
          message: 'This link is flagged by one or more live threat intelligence feeds as known-malicious.'
        });
      }
    } catch (e) {
      liveFeeds = { anyChecked: false, anyFlagged: false, results: [], error: 'threat_intel_unavailable' };
    }
  }

  res.json({ ...local, liveFeeds });
});

router.post('/check-email', async (req, res) => {
  const { body, headers } = req.body || {};
  if (!body || typeof body !== 'string' || !body.trim()) {
    return res.status(400).json({ error: 'Provide the email "body" text to check.' });
  }

  const result = analyzeEmail({ body, headers });

  // Cross-check every extracted link against live feeds too, best-effort.
  const enrichedLinks = await Promise.all(
    result.linkedUrls.map(async (u) => {
      if (!u.valid) return u;
      const feeds = await checkAllFeeds(u.input.startsWith('http') ? u.input : `http://${u.input}`, u.host);
      if (feeds.anyFlagged) {
        u.score = 100;
        u.verdict = 'critical';
      }
      return { ...u, liveFeeds: feeds };
    })
  );

  const worst = enrichedLinks.reduce((w, u) => (u.score > (w?.score ?? -1) ? u : w), null);
  if (worst && worst.verdict === 'critical' && result.verdict !== 'critical') {
    result.score = 100;
    result.verdict = 'critical';
  }

  res.json({ ...result, linkedUrls: enrichedLinks });
});

module.exports = router;
