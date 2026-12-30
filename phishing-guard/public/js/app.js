// ---------- Tab switching (URL vs Email) ----------
function initTabs() {
  const tabs = document.querySelectorAll('.tab-btn');
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      tabs.forEach((t) => t.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById(tab.dataset.target).classList.add('active');
    });
  });
}

// ---------- Hook Meter: an SVG dial gauge, 0-100 ----------
function renderHookMeter(container, score) {
  const clamped = Math.max(0, Math.min(100, score));
  const angle = -90 + (clamped / 100) * 180; // -90deg (left) to +90deg (right)
  const rad = (angle * Math.PI) / 180;
  const cx = 130, cy = 130, r = 92;
  const needleX = cx + r * Math.cos(rad - Math.PI / 2) * -1;
  const needleY = cy + r * Math.sin(rad - Math.PI / 2) * -1;
  // Simpler: compute needle tip directly from angle measured from top.
  const tipX = cx + r * Math.sin((angle * Math.PI) / 180);
  const tipY = cy - r * Math.cos((angle * Math.PI) / 180);

  const color = clamped >= 70 ? '#0b1d33' : clamped >= 40 ? '#c1440e' : clamped >= 15 ? '#f2a531' : '#2e6171';

  container.innerHTML = `
    <svg viewBox="0 0 260 170" role="img" aria-label="Risk gauge showing score ${clamped} out of 100">
      <path d="M 30 140 A 100 100 0 0 1 230 140" fill="none" stroke="#1d3a56" stroke-width="14" stroke-linecap="round" />
      <path d="M 30 140 A 100 100 0 0 1 84 45" fill="none" stroke="#2e6171" stroke-width="14" stroke-linecap="round" />
      <path d="M 84 45 A 100 100 0 0 1 176 45" fill="none" stroke="#f2a531" stroke-width="14" />
      <path d="M 176 45 A 100 100 0 0 1 230 140" fill="none" stroke="#c1440e" stroke-width="14" stroke-linecap="round" />
      <line x1="${cx}" y1="${cy}" x2="${tipX}" y2="${tipY}" stroke="${color}" stroke-width="5" stroke-linecap="round" />
      <circle cx="${cx}" cy="${cy}" r="9" fill="${color}" stroke="#eaf2f1" stroke-width="2" />
    </svg>
  `;
  const reading = container.parentElement.querySelector('.reading');
  if (reading) reading.textContent = clamped;
}

function findingsHtml(findings) {
  return findings
    .map(
      (f) => `
      <div class="finding">
        <span class="dot ${f.severity}"></span>
        <span>${escapeHtml(f.message)}</span>
      </div>`
    )
    .join('');
}

function feedsHtml(liveFeeds) {
  if (!liveFeeds || !liveFeeds.results) return '';
  const lines = liveFeeds.results.map((r) => {
    if (!r.checked) return `· ${labelFor(r.source)}: not checked (${r.reason})`;
    return `· ${labelFor(r.source)}: ${r.flagged ? 'FLAGGED' : 'clean'}`;
  });
  return `<div class="feed-list">${lines.join('<br>')}</div>`;
}

function labelFor(source) {
  return { google_safe_browsing: 'Google Safe Browsing', virustotal: 'VirusTotal', custom_blocklist: 'Custom blocklist' }[source] || source;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function renderResult(container, data, meterEl) {
  container.innerHTML = `
    <div class="result-card">
      <div class="result-header ${data.verdict}">
        <div>
          <div class="eyebrow" style="color:inherit;opacity:0.8">Verdict</div>
          <h3 style="color:inherit;margin:0">${data.verdict.toUpperCase()} RISK</h3>
        </div>
        <span class="tag-strip ${data.verdict}">${data.score}/100</span>
      </div>
      <div class="result-body">
        ${findingsHtml(data.findings)}
        ${feedsHtml(data.liveFeeds)}
      </div>
    </div>
  `;
  if (meterEl) renderHookMeter(meterEl, data.score);
}

async function checkUrl() {
  const input = document.getElementById('url-input');
  const resultBox = document.getElementById('url-result');
  const meter = document.getElementById('url-meter');
  const url = input.value.trim();
  if (!url) return;

  resultBox.innerHTML = '<p><em>Casting the line… checking the link.</em></p>';
  try {
    const res = await fetch('/api/check-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const data = await res.json();
    if (!res.ok) {
      resultBox.innerHTML = `<p>${escapeHtml(data.error || 'Something went wrong.')}</p>`;
      return;
    }
    renderResult(resultBox, data, meter);
  } catch (e) {
    resultBox.innerHTML = '<p>Could not reach the detection service. Is the server running?</p>';
  }
}

async function checkEmail() {
  const body = document.getElementById('email-input').value.trim();
  const from = document.getElementById('email-from').value.trim();
  const replyTo = document.getElementById('email-replyto').value.trim();
  const resultBox = document.getElementById('email-result');
  const meter = document.getElementById('email-meter');
  if (!body) return;

  resultBox.innerHTML = '<p><em>Reading between the lines…</em></p>';
  try {
    const res = await fetch('/api/check-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body, headers: { from, replyTo } })
    });
    const data = await res.json();
    if (!res.ok) {
      resultBox.innerHTML = `<p>${escapeHtml(data.error || 'Something went wrong.')}</p>`;
      return;
    }
    renderResult(resultBox, data, meter);
    if (data.linkedUrls && data.linkedUrls.length) {
      const extra = document.createElement('div');
      extra.className = 'sign-panel sign-panel--teal';
      extra.style.marginTop = '16px';
      extra.innerHTML =
        `<strong>Links found in the message (${data.linkedUrls.length}):</strong>` +
        data.linkedUrls
          .map((u) => `<div style="margin-top:8px"><span class="tag-strip ${u.verdict}">${u.verdict}</span> ${escapeHtml(u.host || u.input)}</div>`)
          .join('');
      resultBox.appendChild(extra);
    }
  } catch (e) {
    resultBox.innerHTML = '<p>Could not reach the detection service. Is the server running?</p>';
  }
}

document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  document.getElementById('check-url-btn')?.addEventListener('click', checkUrl);
  document.getElementById('check-email-btn')?.addEventListener('click', checkEmail);
  document.querySelectorAll('.hook-meter svg').forEach((el) => renderHookMeter(el.parentElement, 0));
  document.getElementById('url-meter') && renderHookMeter(document.getElementById('url-meter'), 0);
  document.getElementById('email-meter') && renderHookMeter(document.getElementById('email-meter'), 0);
});
