/**
 * urlAnalyzer.js
 * Local, offline heuristic scoring for a single URL. No network calls here —
 * this always runs, even with zero API keys configured. Each rule adds
 * "points" toward a 0-100 risk score and pushes a human-readable reason.
 */

const KNOWN_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 'lnkd.in'
]);

// TLDs that are cheap/anonymous to register and are disproportionately
// abused in phishing campaigns. This is a signal, not a verdict.
const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'link', 'work', 'country', 'kim',
  'gq', 'tk', 'ml', 'cf', 'ga', 'review', 'loan', 'download', 'racing',
  'win', 'stream', 'party', 'accountant', 'science'
]);

// A short list of high-value, heavily-impersonated brands used only to
// detect *lookalike* domains (typosquatting), not to accuse real traffic.
const PROTECTED_BRANDS = [
  'paypal', 'google', 'microsoft', 'apple', 'amazon', 'facebook', 'meta',
  'netflix', 'bankofamerica', 'wellsfargo', 'chase', 'americanexpress',
  'instagram', 'whatsapp', 'linkedin', 'dropbox', 'docusign', 'irs',
  'outlook', 'office365', 'coinbase', 'binance', 'steamcommunity', 'adobe'
];

const SENSITIVE_PATH_WORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm',
  'password', 'billing', 'suspend', 'unlock', 'reactivate', 'invoice'
];

/** Levenshtein edit distance, used to catch near-miss brand spoofing. */
function editDistance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) =>
    Array(b.length + 1).fill(0).map((_, j) => (i === 0 ? j : 0))
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
    }
  }
  return dp[a.length][b.length];
}

function isIpAddress(host) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || /^[0-9a-f:]+$/i.test(host) && host.includes(':');
}

function analyzeUrl(rawUrl) {
  const findings = [];
  let score = 0;
  let parsed;

  let candidate = rawUrl.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = 'http://' + candidate; // let people paste bare domains
  }

  try {
    parsed = new URL(candidate);
  } catch (e) {
    return {
      input: rawUrl,
      valid: false,
      score: 100,
      verdict: 'critical',
      findings: [{ severity: 'critical', message: "This isn't a parseable URL — double-check what you pasted." }]
    };
  }

  const host = parsed.hostname.toLowerCase();
  const labels = host.split('.');
  const registrable = labels.slice(-2).join('.');
  const tld = labels[labels.length - 1];

  // 1. Raw IP address instead of a domain name
  if (isIpAddress(host)) {
    score += 30;
    findings.push({ severity: 'high', message: 'The link points to a raw IP address instead of a domain name — legitimate services almost never do this.' });
  }

  // 2. Not using HTTPS
  if (parsed.protocol !== 'https:') {
    score += 15;
    findings.push({ severity: 'medium', message: 'The connection is not encrypted (no HTTPS), so anything you type could be intercepted.' });
  }

  // 3. "@" trick — everything before @ is ignored by browsers as userinfo
  if (candidate.includes('@') && !parsed.username) {
    score += 25;
    findings.push({ severity: 'high', message: 'The URL contains an "@" symbol, a classic trick to disguise the real destination.' });
  } else if (parsed.username) {
    score += 25;
    findings.push({ severity: 'high', message: 'The URL embeds credentials before an "@" to hide the real destination domain.' });
  }

  // 4. Excessive subdomains (e.g. paypal.com.verify-login.xyz)
  if (labels.length >= 5) {
    score += 20;
    findings.push({ severity: 'medium', message: `The domain has ${labels.length} parts — an unusually deep chain of subdomains often used to bury the real host.` });
  }

  // 5. Known URL shortener
  if (KNOWN_SHORTENERS.has(host)) {
    score += 15;
    findings.push({ severity: 'medium', message: 'This is a shortened link, so the real destination is hidden until you click it.' });
  }

  // 6. Risky / cheap TLD
  if (RISKY_TLDS.has(tld)) {
    score += 15;
    findings.push({ severity: 'medium', message: `The ".${tld}" domain ending is heavily used in phishing campaigns because it's cheap and easy to register anonymously.` });
  }

  // 7. Punycode / homograph domains (xn--)
  if (host.includes('xn--')) {
    score += 25;
    findings.push({ severity: 'high', message: 'The domain uses punycode encoding, often used to fake letters from other alphabets that look identical to Latin letters.' });
  }

  // 8. Excess hyphens (paypal-secure-login-verify.com)
  const hyphenCount = (registrable.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    score += 15;
    findings.push({ severity: 'medium', message: 'The domain name is padded with several hyphens, a common way to sneak trusted keywords into a fake domain.' });
  }

  // 9. Sensitive keywords in path/query, aimed at credential harvesting
  const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();
  const hitWords = SENSITIVE_PATH_WORDS.filter((w) => pathAndQuery.includes(w));
  if (hitWords.length >= 2) {
    score += 10;
    findings.push({ severity: 'low', message: `The link's path contains account/security-themed words (${hitWords.slice(0, 3).join(', ')}) often used to sound urgent.` });
  }

  // 10. Brand lookalike detection (typosquatting on the registrable domain).
  // Checked both as a whole and per hyphen-separated token, so
  // "micros0ft-support.com" is caught even though "-support" changes the
  // overall string length too much for a whole-string edit-distance match.
  const domainCore = registrable.split('.')[0];
  const domainTokens = [domainCore, ...domainCore.split('-')];
  let brandFlagged = false;
  for (const brand of PROTECTED_BRANDS) {
    if (domainCore === brand) break; // exact match to a real brand name isn't inherently suspicious
    let matchedToken = null;
    let bestDist = Infinity;
    for (const token of domainTokens) {
      if (!token || token === brand) continue;
      const dist = editDistance(token, brand);
      if (dist > 0 && dist <= 2 && Math.abs(token.length - brand.length) <= 2 && dist < bestDist) {
        bestDist = dist;
        matchedToken = token;
      }
    }
    if (matchedToken) {
      score += 35;
      findings.push({ severity: 'critical', message: `"${matchedToken}" is suspiciously close to the real brand "${brand}" — this looks like typosquatting.` });
      brandFlagged = true;
      break;
    }
    if (domainCore.includes(brand) && domainCore !== brand) {
      score += 20;
      findings.push({ severity: 'high', message: `The domain name contains "${brand}" but isn't actually ${brand}'s real domain.` });
      brandFlagged = true;
      break;
    }
  }

  // 10b. Brand name stuffed into an earlier subdomain label, e.g.
  // "paypal-secure-login.verify-account.top" — the real domain is
  // verify-account.top, but "paypal" is planted earlier to look trustworthy
  // at a glance (people often only skim the start of a long hostname).
  if (!brandFlagged && labels.length > 2) {
    const earlierLabels = labels.slice(0, -2).join('.');
    for (const brand of PROTECTED_BRANDS) {
      if (earlierLabels.includes(brand) && domainCore !== brand) {
        score += 30;
        findings.push({ severity: 'critical', message: `"${brand}" appears in the address, but the real domain is "${registrable}" — the brand name is just window dressing to look trustworthy.` });
        brandFlagged = true;
        break;
      }
    }
  }

  // 11. Unusual port
  if (parsed.port && !['80', '443', ''].includes(parsed.port)) {
    score += 10;
    findings.push({ severity: 'low', message: `The link connects on a non-standard port (${parsed.port}).` });
  }

  // 12. Very long URL (often used to hide the real path/obfuscate)
  if (candidate.length > 100) {
    score += 8;
    findings.push({ severity: 'low', message: 'The URL is unusually long, which can be used to bury a suspicious path deep where it\'s not noticed.' });
  }

  score = Math.min(100, score);
  if (findings.length === 0) {
    findings.push({ severity: 'info', message: 'No local red flags found in the link structure itself. Still verify the sender and destination independently.' });
  }

  return {
    input: rawUrl,
    valid: true,
    host,
    registrableDomain: registrable,
    score,
    verdict: scoreToVerdict(score),
    findings
  };
}

function scoreToVerdict(score) {
  if (score >= 70) return 'critical';
  if (score >= 40) return 'high';
  if (score >= 15) return 'medium';
  return 'low';
}

/** Pull URLs out of a larger block of email text so we can score each one. */
function extractUrls(text) {
  const matches = text.match(/\b((?:https?:\/\/|www\.)[^\s<>"')]+)/gi) || [];
  return [...new Set(matches)];
}

module.exports = { analyzeUrl, extractUrls, scoreToVerdict, editDistance };
