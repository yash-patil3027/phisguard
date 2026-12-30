/**
 * threatIntel.js
 * Thin wrappers around live threat-intel feeds. Every function here is
 * best-effort: if a key is missing, or the upstream call fails/times out,
 * it resolves to { checked: false } instead of throwing, so the rest of
 * the report still renders using local heuristics alone.
 */

const TIMEOUT_MS = 6000;

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), ms))
  ]);
}

/** Google Safe Browsing v4 — lookup API, single URL threat match. */
async function checkGoogleSafeBrowsing(url) {
  const key = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!key) return { source: 'google_safe_browsing', checked: false, reason: 'no_api_key' };

  const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${key}`;
  const body = {
    client: { clientId: 'phishing-guard', clientVersion: '1.0.0' },
    threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: [{ url }]
    }
  };

  try {
    const res = await withTimeout(
      fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
      TIMEOUT_MS
    );
    if (!res.ok) return { source: 'google_safe_browsing', checked: false, reason: `http_${res.status}` };
    const data = await res.json();
    const matches = data.matches || [];
    return {
      source: 'google_safe_browsing',
      checked: true,
      flagged: matches.length > 0,
      threatTypes: matches.map((m) => m.threatType)
    };
  } catch (err) {
    return { source: 'google_safe_browsing', checked: false, reason: 'request_failed' };
  }
}

/** VirusTotal v3 — URL analysis, using the identifier lookup endpoint. */
async function checkVirusTotal(url) {
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key) return { source: 'virustotal', checked: false, reason: 'no_api_key' };

  try {
    // VirusTotal identifies a URL by the base64url of the URL itself.
    const id = Buffer.from(url).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    const res = await withTimeout(
      fetch(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { 'x-apikey': key } }),
      TIMEOUT_MS
    );
    if (res.status === 404) {
      return { source: 'virustotal', checked: true, flagged: false, note: 'not_previously_scanned' };
    }
    if (!res.ok) return { source: 'virustotal', checked: false, reason: `http_${res.status}` };
    const data = await res.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    const malicious = (stats.malicious || 0) + (stats.suspicious || 0);
    return {
      source: 'virustotal',
      checked: true,
      flagged: malicious > 0,
      stats
    };
  } catch (err) {
    return { source: 'virustotal', checked: false, reason: 'request_failed' };
  }
}

function checkCustomBlocklist(host) {
  const list = (process.env.CUSTOM_BLOCKLIST || '')
    .split(',')
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
  if (!list.length) return { source: 'custom_blocklist', checked: false, reason: 'empty' };
  return { source: 'custom_blocklist', checked: true, flagged: list.includes(host.toLowerCase()) };
}

/** Run every configured feed in parallel and merge results. */
async function checkAllFeeds(url, host) {
  const [gsb, vt] = await Promise.all([checkGoogleSafeBrowsing(url), checkVirusTotal(url)]);
  const custom = checkCustomBlocklist(host);
  const results = [gsb, vt, custom];
  const anyFlagged = results.some((r) => r.checked && r.flagged);
  const anyChecked = results.some((r) => r.checked);
  return { anyChecked, anyFlagged, results };
}

module.exports = { checkGoogleSafeBrowsing, checkVirusTotal, checkCustomBlocklist, checkAllFeeds };
