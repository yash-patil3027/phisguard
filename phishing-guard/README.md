# Phishing Guard

A full website with three parts:

1. **Detector** — paste a URL or email text and get a 0–100 risk score with
   plain-English reasons, backed by local heuristics plus optional live
   threat-feed lookups (Google Safe Browsing, VirusTotal).
2. **Protect Yourself** — eight concrete habits that block most phishing
   attempts, plus a section for teams/organizations.
3. **Awareness Tips** — the different types of phishing (spear phishing,
   smishing, vishing, BEC, etc.) and a worked example of a real phishing
   email annotated line by line.

Built as a single Node.js/Express app that serves both the API and the
static frontend, so it deploys as one service.

## Project structure

```
phishing-guard/
├── server.js              # Express app entry point
├── routes/api.js           # /api/check-url, /api/check-email, /api/health
├── utils/
│   ├── urlAnalyzer.js      # Offline heuristic scoring for links
│   ├── emailAnalyzer.js    # Offline heuristic scoring for email text
│   └── threatIntel.js      # Optional live feed integrations
├── public/                 # Static frontend (plain HTML/CSS/JS, no build step)
│   ├── index.html
│   ├── detector.html
│   ├── protect.html
│   ├── awareness.html
│   ├── css/style.css
│   └── js/app.js
├── package.json
└── .env.example
```

## Running it locally

Requires Node.js 18+ (uses the built-in `fetch`).

```bash
npm install
cp .env.example .env      # optional — works fine with no keys filled in
npm start
```

Then open `http://localhost:3000`.

## How detection works

**Local heuristics run instantly and always work, with zero configuration.**
`utils/urlAnalyzer.js` checks things like: raw IP addresses instead of a
domain, missing HTTPS, the `@`-symbol trick, excessive subdomains, known URL
shorteners, cheap/abused TLDs (`.top`, `.xyz`, `.click`, …), punycode
homograph domains, brand name typosquatting (edit-distance against a list of
commonly impersonated brands, including brand names stuffed into a
subdomain), and credential-harvesting keywords in the path.
`utils/emailAnalyzer.js` layers on urgency language, generic greetings,
direct requests for credentials/payment, sender/reply-to domain mismatches,
spoofed display names, and risky attachment mentions — then re-uses the URL
analyzer on any links found in the message body.

**Live threat feeds are optional and additive.** If you add API keys to
`.env`, `utils/threatIntel.js` will also cross-check submitted URLs against:

- **Google Safe Browsing v4** — free tier, get a key at
  https://developers.google.com/safe-browsing/v4/get-started
- **VirusTotal v3** — free tier, get a key at
  https://www.virustotal.com/gui/join-us

If a key is missing or a request to either service fails/times out, that
source is just marked "not checked" — the rest of the report still renders
normally from local heuristics. There's also a `CUSTOM_BLOCKLIST` env var
(comma-separated domains) for hard-blocking domains your own organization
has already confirmed as phishing.

**This is a risk indicator, not a certified verdict.** No heuristic set
catches everything, and legitimate sites can occasionally trip a rule (e.g.
a long marketing URL). Treat a "high" or "critical" score as a strong reason
to verify independently, not as absolute proof.

## API reference

### `POST /api/check-url`
```json
{ "url": "http://paypal-secure-login.verify-account.top/signin" }
```
Returns `{ score, verdict, findings[], liveFeeds }`.

### `POST /api/check-email`
```json
{
  "body": "Dear Customer, verify your account within 24 hours...",
  "headers": { "from": "\"PayPal\" <security@paypa1.com>", "replyTo": "x@other.com" }
}
```
Returns `{ score, verdict, findings[], linkedUrls[] }`.

### `GET /api/health`
Returns which live feeds are currently configured.

## Deploying

This is a standard Node/Express app, so it runs on any Node host: Render,
Railway, Fly.io, a VPS, etc.

1. Push this folder to a Git repo.
2. Set the `GOOGLE_SAFE_BROWSING_API_KEY` / `VIRUSTOTAL_API_KEY` environment
   variables on your host (optional).
3. Build command: `npm install`. Start command: `npm start`.
4. The app listens on `process.env.PORT`, which most hosts set
   automatically.

A rate limiter (`express-rate-limit`) is already applied to `/api/*` — 30
requests/minute per IP by default — to keep the site usable for a real
public audience. Adjust the limits in `server.js` if you expect heavier
traffic.

## Customizing

- **Add more protected brands / risky TLDs**: edit the lists at the top of
  `utils/urlAnalyzer.js`.
- **Add more phishing phrase patterns**: edit the lists at the top of
  `utils/emailAnalyzer.js`.
- **Change the visual design**: everything is driven by CSS custom
  properties (`:root` block) at the top of `public/css/style.css`.
- **Add another threat feed**: follow the pattern in
  `utils/threatIntel.js` and include it in `checkAllFeeds()`.

## Privacy note for a public deployment

The detector sends submitted URLs to whichever third-party threat feeds you
configure. If you deploy this for real users, say so plainly on the page
(the current copy already includes a short disclaimer on `detector.html`) —
don't log or store submitted email text beyond what's needed to answer the
request.
