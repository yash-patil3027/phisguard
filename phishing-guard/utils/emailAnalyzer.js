/**
 * emailAnalyzer.js
 * Heuristic scoring for pasted email text (body, and optionally headers).
 * Reuses urlAnalyzer for any links found inside the message.
 */

const { analyzeUrl, extractUrls } = require('./urlAnalyzer');

const URGENCY_PHRASES = [
  'act now', 'act immediately', 'immediate action', 'verify your account',
  'account will be suspended', 'account has been suspended', 'account locked',
  'unusual activity', 'confirm your identity', 'within 24 hours',
  'within 48 hours', 'limited time', 'final notice', 'failure to comply',
  'your account will be closed', 'click here immediately', 'urgent',
  'suspended due to', 'unauthorized login', 'security alert'
];

const CREDENTIAL_REQUESTS = [
  'enter your password', 'confirm your password', 'social security number',
  'ssn', 'credit card number', 'card number', 'cvv', 'pin number',
  'login credentials', 'update your billing', 'banking details',
  'wire transfer', 'gift card', 'itunes card', 'verify your payment'
];

const GENERIC_GREETINGS = [
  'dear customer', 'dear user', 'dear valued customer', 'dear account holder',
  'dear member', 'dear client', 'hello dear', 'attention:'
];

const RISKY_ATTACHMENT_MENTION = /\.(exe|scr|js|vbs|bat|cmd|jar|zip|iso|html?)\b/gi;

function analyzeEmail({ body = '', headers = {} } = {}) {
  const findings = [];
  let score = 0;
  const lowerBody = body.toLowerCase();

  const hitUrgency = URGENCY_PHRASES.filter((p) => lowerBody.includes(p));
  if (hitUrgency.length) {
    score += Math.min(25, 8 * hitUrgency.length);
    findings.push({
      severity: hitUrgency.length >= 2 ? 'high' : 'medium',
      message: `Uses urgency/pressure language ("${hitUrgency[0]}") designed to make you act before thinking.`
    });
  }

  const hitCreds = CREDENTIAL_REQUESTS.filter((p) => lowerBody.includes(p));
  if (hitCreds.length) {
    score += Math.min(35, 15 * hitCreds.length);
    findings.push({
      severity: 'critical',
      message: `Directly asks for sensitive information or payment ("${hitCreds[0]}"). Legitimate organizations don't request this by email.`
    });
  }

  const hitGreeting = GENERIC_GREETINGS.filter((p) => lowerBody.includes(p));
  if (hitGreeting.length) {
    score += 10;
    findings.push({
      severity: 'low',
      message: `Uses a generic greeting ("${hitGreeting[0]}") instead of your actual name — a sign of a mass phishing blast.`
    });
  }

  if (RISKY_ATTACHMENT_MENTION.test(body)) {
    score += 20;
    findings.push({
      severity: 'high',
      message: 'Mentions an attachment type (.exe, .zip, .js, .html, etc.) commonly used to deliver malware.'
    });
  }

  // Sender / display-name mismatch, if headers were provided
  const from = (headers.from || '').toLowerCase();
  const replyTo = (headers.replyTo || headers['reply-to'] || '').toLowerCase();
  if (from && replyTo && !replyTo.includes('@') === false) {
    const fromDomain = extractDomainFromHeader(from);
    const replyDomain = extractDomainFromHeader(replyTo);
    if (fromDomain && replyDomain && fromDomain !== replyDomain) {
      score += 20;
      findings.push({
        severity: 'high',
        message: `The "From" domain (${fromDomain}) doesn't match the "Reply-To" domain (${replyDomain}) — replies would go somewhere else entirely.`
      });
    }
  }
  if (from) {
    const displayNameMatch = from.match(/^"?([^"<]*)"?\s*<([^>]+)>/);
    if (displayNameMatch) {
      const displayName = displayNameMatch[1].toLowerCase();
      const address = displayNameMatch[2];
      const wellKnown = ['paypal', 'microsoft', 'apple', 'amazon', 'bank', 'google', 'irs'];
      const claimed = wellKnown.find((brand) => displayName.includes(brand));
      if (claimed && !address.includes(claimed)) {
        score += 25;
        findings.push({
          severity: 'critical',
          message: `The display name claims to be "${displayNameMatch[1]}" but the actual email address (${address}) doesn't match that organization.`
        });
      }
    }
  }

  // Links embedded in the body
  const urls = extractUrls(body);
  const urlResults = urls.map(analyzeUrl);
  const worstUrl = urlResults.reduce((worst, r) => (r.score > (worst?.score ?? -1) ? r : worst), null);
  if (worstUrl && worstUrl.score >= 15) {
    score += Math.round(worstUrl.score * 0.4);
    findings.push({
      severity: worstUrl.verdict,
      message: `Contains a link (${worstUrl.host || worstUrl.input}) that itself scores as ${worstUrl.verdict} risk.`
    });
  } else if (urls.length === 0 && (hitUrgency.length || hitCreds.length)) {
    findings.push({
      severity: 'info',
      message: 'No links found in the text, but the language pattern still matches common phishing scripts.'
    });
  }

  score = Math.min(100, score);
  if (findings.length === 0) {
    findings.push({ severity: 'info', message: 'No local red flags found in the wording. Still verify the sender address and any links independently.' });
  }

  return {
    score,
    verdict: score >= 70 ? 'critical' : score >= 40 ? 'high' : score >= 15 ? 'medium' : 'low',
    findings,
    linkedUrls: urlResults
  };
}

function extractDomainFromHeader(headerValue) {
  const match = headerValue.match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return match ? match[1].toLowerCase() : null;
}

module.exports = { analyzeEmail };
