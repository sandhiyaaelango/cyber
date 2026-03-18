/**
 * CyberAI Shield — API Client
 * Handles JWT storage, refresh, and all backend calls.
 */

const API_BASE = "http://localhost:8000/api";

// ── Token Management ─────────────────────────────────────────────────────────

const Auth = {
  getAccessToken:  () => localStorage.getItem("access_token"),
  getRefreshToken: () => localStorage.getItem("refresh_token"),
  getUser:         () => JSON.parse(localStorage.getItem("user") || "null"),

  store(tokens) {
    localStorage.setItem("access_token",  tokens.access_token);
    localStorage.setItem("refresh_token", tokens.refresh_token);
    localStorage.setItem("user", JSON.stringify(tokens.user));
  },

  clear() {
    localStorage.removeItem("access_token");
    localStorage.removeItem("refresh_token");
    localStorage.removeItem("user");
  },

  isLoggedIn() { return !!this.getAccessToken(); },

  redirect() {
    if (!this.isLoggedIn() &&
        !window.location.pathname.endsWith("login.html") &&
        !window.location.pathname.endsWith("register.html")) {
      window.location.href = "login.html";
    }
  },
};

// ── Core fetch wrapper ───────────────────────────────────────────────────────

async function apiFetch(path, options = {}, retry = true) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const token = Auth.getAccessToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;

  // FormData — let browser set content-type automatically
  if (options.body instanceof FormData) delete headers["Content-Type"];

  const res = await fetch(API_BASE + path, { ...options, headers });

  if (res.status === 401 && retry) {
    // Try refresh
    const rt = Auth.getRefreshToken();
    if (rt) {
      const rRes = await fetch(API_BASE + "/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: rt }),
      });
      if (rRes.ok) {
        const data = await rRes.json();
        Auth.store(data);
        return apiFetch(path, options, false);
      }
    }
    Auth.clear();
    window.location.href = "login.html";
    return null;
  }

  return res;
}

async function apiJSON(path, options = {}) {
  const res = await apiFetch(path, options);
  if (!res) return null;
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json();
}

// ── Auth API ─────────────────────────────────────────────────────────────────

const AuthAPI = {
  async register(name, email, password) {
    return apiJSON("/auth/register", {
      method: "POST",
      body: JSON.stringify({ name, email, password }),
    });
  },

  async login(email, password) {
    return apiJSON("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
  },

  async logout() {
    const rt = Auth.getRefreshToken();
    if (rt) {
      await apiFetch("/auth/logout", {
        method: "POST",
        body: JSON.stringify({ refresh_token: rt }),
      }).catch(() => {});
    }
    Auth.clear();
    window.location.href = "login.html";
  },

  async oauthGoogle(code, redirectUri) {
    return apiJSON("/auth/oauth/google", {
      method: "POST",
      body: JSON.stringify({ code, redirect_uri: redirectUri }),
    });
  },

  async oauthGitHub(code) {
    return apiJSON("/auth/oauth/github", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },
};

// ── Logs API ──────────────────────────────────────────────────────────────────

const LogsAPI = {
  async upload(file, logType, onProgress) {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("log_type", logType);

    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", API_BASE + "/logs/upload");
      const token = Auth.getAccessToken();
      if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);

      xhr.upload.addEventListener("progress", (e) => {
        if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total * 100);
      });
      xhr.addEventListener("load", () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(JSON.parse(xhr.responseText));
        } else {
          const err = JSON.parse(xhr.responseText || "{}");
          reject(new Error(err.detail || "Upload failed"));
        }
      });
      xhr.addEventListener("error", () => reject(new Error("Network error")));
      xhr.send(fd);
    });
  },

  async list()         { return apiJSON("/logs/"); },
  async get(id)        { return apiJSON(`/logs/${id}`); },
  async delete(id)     { return apiFetch(`/logs/${id}`, { method: "DELETE" }); },
};

// ── Threats API ───────────────────────────────────────────────────────────────

const ThreatsAPI = {
  async list(uploadId, severity, limit = 100) {
    const params = new URLSearchParams();
    if (uploadId) params.set("upload_id", uploadId);
    if (severity) params.set("severity", severity);
    params.set("limit", limit);
    return apiJSON(`/threats/?${params}`);
  },

  async get(id) { return apiJSON(`/threats/${id}`); },
  async getMitreSummary() { return apiJSON("/threats/mitre-summary"); },
};

// ── Reports API ───────────────────────────────────────────────────────────────

const ReportsAPI = {
  async list()      { return apiJSON("/reports/"); },
  async get(uploadId) { return apiJSON(`/reports/${uploadId}`); },
};

// ── Dashboard API ─────────────────────────────────────────────────────────────

const DashboardAPI = {
  async stats() { return apiJSON("/dashboard/stats"); },
};

// ── Alert Rules API ──────────────────────────────────────────────────────────

const AlertRulesAPI = {
  async list() { return apiJSON("/alert-rules/"); },
  async create(rule) {
    return apiJSON("/alert-rules/", {
      method: "POST",
      body: JSON.stringify(rule),
    });
  },
  async update(id, rule) {
    return apiJSON(`/alert-rules/${id}`, {
      method: "PUT",
      body: JSON.stringify(rule),
    });
  },
  async delete(id) {
    return apiJSON(`/alert-rules/${id}`, { method: "DELETE" });
  },
  async history() {
    return apiJSON("/alert-rules/history");
  }
};

// ── Chatbot API ───────────────────────────────────────────────────────────────

const ChatAPI = {
  _sessionId: localStorage.getItem("chat_session") || null,

  async send(message) {
    const data = await apiJSON("/chatbot/", {
      method: "POST",
      body: JSON.stringify({ message, session_id: this._sessionId }),
    });
    if (data?.session_id) {
      this._sessionId = data.session_id;
      localStorage.setItem("chat_session", data.session_id);
    }
    return data;
  },

  reset() {
    this._sessionId = null;
    localStorage.removeItem("chat_session");
  },
};

// ── Utility helpers ───────────────────────────────────────────────────────────

function severityClass(sev) {
  return { critical: "badge-critical", high: "badge-high", medium: "badge-medium", low: "badge-low" }[sev] || "";
}

function threatIcon(type) {
  return {
    brute_force:   "🔐",
    port_scan:     "🔍",
    sql_injection: "💉",
    c2_beacon:     "📡",
    ddos:          "🌊",
    anomaly:       "⚠️",
    clean:         "✅",
  }[type] || "⚡";
}

function timeAgo(dateStr) {
  if (!dateStr) return "—";
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

function riskColor(score) {
  if (score >= 70) return "var(--red)";
  if (score >= 40) return "var(--orange)";
  if (score >= 20) return "var(--yellow)";
  return "var(--green)";
}

// ── Toast ─────────────────────────────────────────────────────────────────────

function showToast(message, type = "info") {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    container.className = "toast-container";
    document.body.appendChild(container);
  }
  const icons = { info: "💡", success: "✅", error: "❌", warning: "⚠️" };
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.innerHTML = `<span class="toast-icon">${icons[type] || "💡"}</span><span>${message}</span>`;
  container.appendChild(toast);
  setTimeout(() => { toast.style.opacity = "0"; setTimeout(() => toast.remove(), 400); }, 3200);
}

// ── Init guard ────────────────────────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
  Auth.redirect();

  // Populate user info in nav/sidebar
  const user = Auth.getUser();
  if (user) {
    document.querySelectorAll("[data-user-name]").forEach(el => el.textContent = user.name);
    document.querySelectorAll("[data-user-email]").forEach(el => el.textContent = user.email);
    document.querySelectorAll("[data-user-role]").forEach(el => el.textContent = user.role || "Analyst");
    document.querySelectorAll("[data-user-initials]").forEach(el => {
      el.textContent = user.name.split(" ").map(w => w[0]).join("").toUpperCase().slice(0, 2);
    });
    document.querySelectorAll("[data-user-provider]").forEach(el => {
      const icons = { google: "🔵", github: "🐙", local: "🔑" };
      el.textContent = icons[user.provider] || "🔑";
    });
  }

  // Logout buttons
  document.querySelectorAll("[data-logout]").forEach(el => {
    el.addEventListener("click", () => AuthAPI.logout());
  });
});
