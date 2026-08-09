// Point this at your deployed backend URL. Set on window before this file
// loads (see index.html <head>), falls back to localhost for local dev.
const API_URL = window.PAHLEJAANCH_API || "http://localhost:8000";

const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const statusEl = document.getElementById('status');
const statusText = document.getElementById('statusText');
const errorBox = document.getElementById('errorBox');
const reportEl = document.getElementById('report');

dropzone.addEventListener('click', () => fileInput.click());
dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', e => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener('change', () => {
  if (fileInput.files.length) handleFile(fileInput.files[0]);
});

function resetUI() {
  errorBox.classList.remove('active');
  reportEl.classList.remove('active');
  reportEl.innerHTML = '';
}

function showError(msg) {
  statusEl.classList.remove('active');
  errorBox.textContent = msg;
  errorBox.classList.add('active');
}

// Maps raw HTTP statuses to plain-language messages. Falls back to the
// backend's own detail text (e.g. for 422 "not a valid APK" cases, which
// are already specific and useful), then to a generic message.
function friendlyErrorMessage(status, backendDetail) {
  switch (status) {
    case 429:
      return "You're checking APKs a bit fast — please wait a minute and try again.";
    case 413:
      return 'This file is larger than our 50MB limit.';
    case 400:
      return backendDetail || 'Please upload a valid .apk file.';
    case 422:
      return backendDetail || "This doesn't look like a valid APK file — it may be corrupted.";
    case 502:
    case 503:
    case 504:
      return 'The server is waking up or briefly unavailable — please try again in about 30 seconds.';
    default:
      if (status >= 500) {
        return 'Something went wrong on our end. Please try again in a moment.';
      }
      return backendDetail || `Something went wrong (error ${status}). Please try again.`;
  }
}

async function handleFile(file) {
  resetUI();
  if (!file.name.toLowerCase().endsWith('.apk')) {
    showError('Please choose a .apk file.');
    return;
  }
  if (file.size > 50 * 1024 * 1024) {
    showError('File is larger than the 50MB limit.');
    return;
  }

  statusText.textContent = 'Uploading and parsing manifest…';
  statusEl.classList.add('active');

  const formData = new FormData();
  formData.append('file', file);

  // Abort the request if the backend hangs — without this, a stuck server
  // (e.g. a slow/looping APK parse) leaves the user staring at a spinner
  // forever with no feedback.
  const controller = new AbortController();
  const timeoutMs = 45000;
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  // Bump the status message if it's taking a while, so it doesn't feel frozen.
  const slowNoticeId = setTimeout(() => {
    statusText.textContent = 'Still working — larger or obfuscated APKs can take a bit longer…';
  }, 12000);

  try {
    const resp = await fetch(`${API_URL}/analyze`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      const err = new Error(friendlyErrorMessage(resp.status, errData.detail));
      err.status = resp.status;
      throw err;
    }
    const data = await resp.json();
    statusEl.classList.remove('active');
    renderReport(data);
  } catch (err) {
    if (err.name === 'AbortError') {
      showError('This is taking too long to analyze (over 45s) — the server may be busy or this file may be malformed. Please try again in a moment.');
    } else if (err instanceof TypeError) {
      // fetch() throws a generic TypeError for network-level failures
      // (server unreachable, DNS failure, CORS block) — no HTTP status exists.
      showError("Couldn't reach the server. Check your connection and try again.");
    } else {
      showError(err.message || 'Something went wrong analyzing this file. Please try again.');
    }
  } finally {
    clearTimeout(timeoutId);
    clearTimeout(slowNoticeId);
  }
}

function verdictClass(verdict) {
  if (verdict === 'Dangerous') return 'dangerous';
  if (verdict === 'Caution') return 'caution';
  return 'safe';
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s == null ? '' : String(s);
  return d.innerHTML;
}

function renderReport(data) {
  const vClass = verdictClass(data.verdict);

  let findingsHtml = (data.findings || []).map(f => `
    <div class="finding ${esc(f.severity)}">
      <div class="dot"></div>
      <div class="finding-body">
        <div class="ftitle">${esc(f.title)}</div>
        <div class="fdetail">${esc(f.detail)}</div>
      </div>
    </div>
  `).join('');

  const riskySet = new Set(data.dangerous_permissions || []);
  let permsHtml = (data.permissions || []).slice(0, 40).map(p => {
    const short = p.replace('android.permission.', '');
    const risky = riskySet.has(p) ? 'risky' : '';
    return `<span class="perm-tag ${risky}">${esc(short)}</span>`;
  }).join('');
  if (!data.permissions || data.permissions.length === 0) {
    permsHtml = '<span class="perm-tag">No permissions requested</span>';
  }

  let vtHtml = '';
  if (data.virustotal && data.virustotal.known) {
    vtHtml = `
      <div class="meta-cell">
        <div class="k">VirusTotal</div>
        <div class="v">${esc(data.virustotal.malicious)} / ${esc(data.virustotal.total_engines)} engines flag this file</div>
      </div>`;
  } else if (data.virustotal && data.virustotal.known === false) {
    vtHtml = `
      <div class="meta-cell">
        <div class="k">VirusTotal</div>
        <div class="v">Not previously seen — no signature match</div>
      </div>`;
  }

  reportEl.innerHTML = `
    <div class="verdict-row">
      <div class="stamp ${vClass}">${esc(data.verdict)}</div>
      <div class="app-meta">
        <div class="name">${esc(data.app_name)}</div>
        <div class="pkg">${esc(data.package_name)}</div>
      </div>
      <div class="risk-score">
        <div class="num">${esc(data.risk_score)}</div>
        <div class="lbl">Risk / 100</div>
      </div>
    </div>

    <div class="section-label">Findings</div>
    <div class="findings">${findingsHtml}</div>

    <div class="meta-grid">
      <div class="meta-cell">
        <div class="k">Version</div>
        <div class="v">${esc(data.version_name)} (${esc(data.version_code)})</div>
      </div>
      <div class="meta-cell">
        <div class="k">Signed</div>
        <div class="v">${data.is_signed ? 'Yes' : 'No — unsigned'}</div>
      </div>
      ${vtHtml}
      <div class="meta-cell">
        <div class="k">SHA-256</div>
        <div class="v" style="font-size:11px;">${esc(data.sha256)}</div>
      </div>
    </div>

    <div class="section-label">Permissions requested (${esc((data.permissions||[]).length)})</div>
    <div class="perm-list">${permsHtml}</div>

    <div class="share-row">
      <button class="share-btn" id="shareBtn">Copy shareable link</button>
      <span class="share-copied" id="shareCopied">Link copied</span>
    </div>
  `;
  reportEl.classList.add('active');

  const shareBtn = document.getElementById('shareBtn');
  const shareCopied = document.getElementById('shareCopied');
  if (shareBtn && data.sha256) {
    shareBtn.addEventListener('click', async () => {
      const url = `${location.origin}${location.pathname}?hash=${data.sha256}`;
      try {
        await navigator.clipboard.writeText(url);
      } catch (e) {
        // Clipboard API can fail (older browsers, insecure context) —
        // fall back to a manual-select prompt rather than doing nothing.
        window.prompt('Copy this link:', url);
        return;
      }
      shareCopied.classList.add('active');
      setTimeout(() => shareCopied.classList.remove('active'), 2000);
    });
  }
}

// If the page was opened with ?hash=<sha256>, load that shared report
// directly instead of showing an empty upload form.
async function loadSharedReport(hash) {
  resetUI();
  statusText.textContent = 'Loading shared report…';
  statusEl.classList.add('active');
  try {
    const resp = await fetch(`${API_URL}/report/${hash}`);
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(friendlyErrorMessage(resp.status, errData.detail));
    }
    const data = await resp.json();
    statusEl.classList.remove('active');
    renderReport(data);
  } catch (err) {
    showError(err.message || "Couldn't load that shared report.");
  }
}

(function initFromUrl() {
  const params = new URLSearchParams(location.search);
  const hash = params.get('hash');
  if (hash && /^[a-fA-F0-9]{64}$/.test(hash)) {
    loadSharedReport(hash.toLowerCase());
  }
})();