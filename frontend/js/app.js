// ═══════════════════════════════════════════════════════
//  CyberAI Shield — Frontend API Client & Shared Utils
// ═══════════════════════════════════════════════════════

const API_BASE = 'http://localhost:8000/api';

// ── Token storage ──────────────────────────────────────
const Auth = {
  getAccess()  { return localStorage.getItem('access_token'); },
  getRefresh() { return localStorage.getItem('refresh_token'); },
  getUser()    { const u = localStorage.getItem('user'); return u ? JSON.parse(u) : null; },
  save(data)   {
    localStorage.setItem('access_token',  data.access_token);
    localStorage.setItem('refresh_token', data.refresh_token);
    localStorage.setItem('user', JSON.stringify(data.user));
  },
  clear() {
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
    localStorage.removeItem('user');
  },
  isLoggedIn() { return !!this.getAccess(); },
};

// ── HTTP helper ────────────────────────────────────────
async function api(method, path, body = null, isForm = false) {
  const headers = {};
  const token = Auth.getAccess();
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const opts = { method, headers };

  if (body) {
    if (isForm) {
      opts.body = body;
    } else {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
  }

  let res = await fetch(API_BASE + path, opts);

  // Attempt token refresh once
  if (res.status === 401 && Auth.getRefresh()) {
    const rr = await fetch(API_BASE + '/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: Auth.getRefresh() }),
    });
    if (rr.ok) {
      const data = await rr.json();
      Auth.save(data);
      headers['Authorization'] = `Bearer ${data.access_token}`;
      res = await fetch(API_BASE + path, { ...opts, headers });
    } else {
      Auth.clear();
      window.location.href = 'login.html';
      return;
    }
  }

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || res.statusText);
  }

  if (res.status === 204) return null;
  return res.json();
}

// ── Convenience wrapper (used in some pages) ───────────
async function apiJSON(path, method = 'GET', body = null) {
  return api(method, path, body);
}

// ── Toast ──────────────────────────────────────────────
function toast(msg, type = 'info') {
  let wrap = document.getElementById('toast-wrap');
  if (!wrap) {
    wrap = document.createElement('div');
    wrap.id = 'toast-wrap';
    wrap.className = 'toast-wrap';
    document.body.appendChild(wrap);
  }
  const icons = { info: '💡', success: '✅', error: '❌', warning: '⚠️' };
  const el = document.createElement('div');
  el.className = 'toast';
  el.innerHTML = `<span class="toast-icon">${icons[type]||'💡'}</span><span>${msg}</span>`;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

// alias used by some pages
function showToast(msg, type) { toast(msg, type); }

// ── Auth guard ─────────────────────────────────────────
function requireAuth() {
  if (!Auth.isLoggedIn()) {
    window.location.href = 'login.html';
    return false;
  }
  return true;
}

// ── Build shared layout ────────────────────────────────
function buildLayout(activePage) {
  const user = Auth.getUser() || { name: 'Alex Rivera', role: 'analyst', email: '' };
  const initials = user.name.split(' ').map(w => w[0]).join('').toUpperCase().slice(0, 2);

  const pages = [
    { id: 'dashboard',       href: 'index.html',           icon: '⊞',  label: 'Dashboard' },
    { id: 'threat-analysis', href: 'threat-analysis.html', icon: '⚡',  label: 'Threat Intel' },
    { id: 'incidents',       href: 'incidents.html',       icon: '📋',  label: 'Incident Reports' },
    { id: 'alerts',          href: 'alerts.html',          icon: '🔔',  label: 'Alerts Center' },
    { id: 'upload-logs',     href: 'upload-logs.html',     icon: '☁️',  label: 'Upload Logs', section: 'TOOLS' },
    { id: 'chatbot',         href: 'chatbot.html',         icon: '🤖',  label: 'SOC Chatbot' },
    { id: 'settings',        href: 'settings.html',        icon: '⚙️',  label: 'Settings', section: 'CONFIG' },
  ];

  // Navbar
  document.body.insertAdjacentHTML('afterbegin', `
    <nav class="nav">
      <button class="nav-hamburger" onclick="toggleSidebar()" aria-label="Toggle sidebar">
        <span></span><span></span><span></span>
      </button>
      <a href="index.html" class="nav-brand">
        <div class="nav-logo">🛡️</div>
        <div>
          <div class="nav-name">CyberAI <span>Shield</span></div>
          <div class="nav-ver">V2.4 ENTERPRISE</div>
        </div>
      </a>
      <div class="nav-links">
        <a href="index.html"           class="${activePage==='dashboard'?'active':''}">Dashboard</a>
        <a href="threat-analysis.html" class="${activePage==='threat-analysis'?'active':''}">Threats</a>
        <a href="alerts.html"          class="${activePage==='alerts'?'active':''}">Alerts</a>
        <a href="incidents.html"       class="${activePage==='incidents'?'active':''}">Reports</a>
        <a href="chatbot.html"         class="${activePage==='chatbot'?'active':''}">SOC Bot</a>
      </div>
      <div class="nav-right">
        <div class="nav-search">
          <span style="font-size:12px;color:var(--txt3)">🔍</span>
          <input type="text" placeholder="Search threats...">
        </div>
        <div class="nav-icon" title="Notifications">🔔<span class="nav-badge">3</span></div>
        <div class="nav-user">
          <div class="nav-avatar">${initials}</div>
          <div>
            <div class="nav-uname">${user.name}</div>
            <div class="nav-urole">${user.role}</div>
          </div>
        </div>
        <button class="nav-logout" title="Logout" onclick="handleLogout()">⎋</button>
      </div>
    </nav>
    <div class="sidebar-overlay" id="sidebar-overlay" onclick="closeSidebar()"></div>`);

  // Sidebar
  let prevSection = '';
  let sidebarLinks = '';
  pages.forEach(p => {
    if (p.section && p.section !== prevSection) {
      prevSection = p.section;
      sidebarLinks += `<div class="sidebar-label" style="margin-top:10px">${p.section}</div>`;
    }
    sidebarLinks += `<a href="${p.href}" class="sidebar-link ${activePage===p.id?'active':''}">
      <span class="icon">${p.icon}</span> ${p.label}</a>`;
  });

  const layout = document.querySelector('.layout');
  if (layout) {
    layout.insertAdjacentHTML('afterbegin', `
      <div class="sidebar" id="sidebar">
        <div class="sidebar-label">MAIN MENU</div>
        ${sidebarLinks}
        <div class="sidebar-bottom">
          <div class="plan-card">
            <div class="plan-name">Premium Plan</div>
            <div class="plan-ver">V 2.4.0 Active</div>
            <button class="plan-btn">MANAGE</button>
          </div>
        </div>
        <div class="sidebar-user">
          <div class="su-avatar">${initials}</div>
          <div>
            <div class="su-name">${user.name}</div>
            <div class="su-role">${user.role}</div>
          </div>
          <span class="su-logout" title="Logout" onclick="handleLogout()">⎋</span>
        </div>
      </div>`);
  }

  // Status bar
  document.body.insertAdjacentHTML('beforeend', `
    <div class="statusbar">
      <div class="sb-item"><span class="sb-dot dot-g"></span> SYSTEM: OPERATIONAL</div>
      <div class="sb-item"><span class="sb-dot dot-c"></span> AI CORE: SYNCING</div>
      <div class="sb-item"><span class="sb-dot dot-y"></span> ML: READY</div>
      <div class="sb-right">CYBERAI SHIELD V2.4 · <span id="sb-clock">--:--:-- UTC</span></div>
    </div>`);

  // Toast container (if not already present)
  if (!document.getElementById('toast-wrap')) {
    document.body.insertAdjacentHTML('beforeend', '<div id="toast-wrap" class="toast-wrap"></div>');
  }

  // Clock
  const clockEl = document.getElementById('sb-clock');
  if (clockEl) {
    const tick = () => { clockEl.textContent = new Date().toUTCString().slice(17, 25) + ' UTC'; };
    tick(); setInterval(tick, 1000);
  }
}

// ── Sidebar toggle (mobile) ────────────────────────────
function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  const ov = document.getElementById('sidebar-overlay');
  if (!sb) return;
  sb.classList.toggle('open');
  if (ov) ov.classList.toggle('visible');
}

function closeSidebar() {
  const sb = document.getElementById('sidebar');
  const ov = document.getElementById('sidebar-overlay');
  if (sb) sb.classList.remove('open');
  if (ov) ov.classList.remove('visible');
}

// ── Logout ─────────────────────────────────────────────
function handleLogout() {
  Auth.clear();
  window.location.href = 'login.html';
}

// ── Animate progress bars ──────────────────────────────
function animateBars() {
  setTimeout(() => {
    document.querySelectorAll('[data-w]').forEach(el => {
      el.style.width = el.dataset.w;
    });
  }, 350);
}

// ── Badge/severity helpers ─────────────────────────────
function severityBadge(sev) {
  const map = { critical:'badge-critical', high:'badge-high', medium:'badge-medium', low:'badge-low' };
  return `<span class="badge ${map[sev]||'badge-low'}">${sev}</span>`;
}

function riskColor(score) {
  if (score >= 70) return 'var(--red)';
  if (score >= 40) return 'var(--orange)';
  if (score >= 20) return 'var(--yellow)';
  return 'var(--green)';
}

function threatIcon(type) {
  const map = { brute_force:'🔨', sql_injection:'💉', c2_beacon:'📡', ddos:'💥', port_scan:'🔍', anomaly:'⚠️' };
  return map[type] || '⚡';
}

// ── Format bytes ───────────────────────────────────────
function fmtBytes(b) {
  if (b > 1e6) return (b/1e6).toFixed(1) + ' MB';
  if (b > 1e3) return (b/1e3).toFixed(1) + ' KB';
  return b + ' B';
}

// ── Relative time ──────────────────────────────────────
function relTime(isoStr) {
  if (!isoStr) return '—';
  const diff = (Date.now() - new Date(isoStr)) / 1000;
  if (diff < 60)    return Math.floor(diff) + 's ago';
  if (diff < 3600)  return Math.floor(diff/60) + 'm ago';
  if (diff < 86400) return Math.floor(diff/3600) + 'h ago';
  return new Date(isoStr).toLocaleDateString();
}

// ── Severity class helper ─────────────────────────────
function severityClass(sev) {
  const m = { critical:'badge-critical', high:'badge-high', medium:'badge-medium', low:'badge-low' };
  return m[sev] || 'badge-low';
}

// ── SHAP visualization ────────────────────────────────
function renderShap(shap_values, container) {
  if (!shap_values || !Object.keys(shap_values).length) {
    container.innerHTML = '<p class="text-muted text-xs">SHAP values not available for this event.</p>';
    return;
  }
  const sorted = Object.entries(shap_values).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  const maxVal  = Math.max(...sorted.map(([,v]) => Math.abs(v)));
  container.innerHTML = sorted.map(([feat, val]) => {
    const pct = maxVal > 0 ? (Math.abs(val) / maxVal * 100).toFixed(1) : 0;
    const cls = val >= 0 ? 'shap-fill-pos' : 'shap-fill-neg';
    return `
      <div class="shap-row">
        <span class="shap-feat">${feat.replace(/_/g,' ')}</span>
        <div class="shap-track"><div class="${cls}" style="width:${pct}%"></div></div>
        <span class="shap-val">${val.toFixed(3)}</span>
      </div>`;
  }).join('');
}
