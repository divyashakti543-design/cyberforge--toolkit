/**
 * main.js — shared CyberForge frontend utilities.
 * Handles: theme persistence, toast notifications, a small fetch wrapper
 * (CFApi), local scan-history storage, and generic UI helpers reused
 * across every module page.
 */

(function () {
  "use strict";

  /* ---------------------------- Theme toggle ---------------------------- */
  const THEME_KEY = "cyberforge-theme";

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const label = document.querySelector(".theme-toggle-label");
    const icon = document.querySelector(".theme-toggle-icon");
    if (label) label.textContent = theme === "dark" ? "Dark Mode" : "Light Mode";
    if (icon) icon.textContent = theme === "dark" ? "☾" : "☀";
  }

  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY) || "dark";
    applyTheme(saved);
    const toggle = document.getElementById("theme-toggle");
    if (toggle) {
      toggle.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme");
        const next = current === "dark" ? "light" : "dark";
        localStorage.setItem(THEME_KEY, next);
        applyTheme(next);
      });
    }
  }

  /* ------------------------------- Toasts --------------------------------- */
  function showToast(message, type = "info", timeout = 4200) {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transition = "opacity 200ms ease";
      setTimeout(() => toast.remove(), 220);
    }, timeout);
  }
  window.showToast = showToast;

  /* ------------------------------ API helper ------------------------------- */
  async function apiPost(url, body) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    let data;
    try {
      data = await resp.json();
    } catch (e) {
      throw new Error("Server returned an invalid response.");
    }
    if (!resp.ok || data.success === false) {
      throw new Error(data.error || `Request failed (HTTP ${resp.status}).`);
    }
    return data.data;
  }

  async function apiUpload(url, formData) {
    const resp = await fetch(url, { method: "POST", body: formData });
    let data;
    try {
      data = await resp.json();
    } catch (e) {
      throw new Error("Server returned an invalid response.");
    }
    if (!resp.ok || data.success === false) {
      throw new Error(data.error || `Upload failed (HTTP ${resp.status}).`);
    }
    return data.data;
  }

  async function apiGet(url) {
    const resp = await fetch(url);
    let data;
    try {
      data = await resp.json();
    } catch (e) {
      throw new Error("Server returned an invalid response.");
    }
    if (!resp.ok || data.success === false) {
      throw new Error(data.error || `Request failed (HTTP ${resp.status}).`);
    }
    return data.data;
  }

  window.CFApi = { post: apiPost, get: apiGet, upload: apiUpload };

  /* ------------------------------ Generic helpers --------------------------- */
  function setLoading(button, isLoading, loadingText = "Analyzing...") {
    if (!button) return;
    if (isLoading) {
      button.dataset.originalText = button.innerHTML;
      button.disabled = true;
      button.innerHTML = `<span class="spinner"></span> ${loadingText}`;
    } else {
      button.disabled = false;
      if (button.dataset.originalText) button.innerHTML = button.dataset.originalText;
    }
  }
  window.CFUtils = {
    setLoading,
    severityBadgeClass(sev) {
      const map = {
        Critical: "badge-critical", High: "badge-high", Medium: "badge-medium",
        Low: "badge-low", Minimal: "badge-minimal", Info: "badge-info",
        Malicious: "badge-malicious", Suspicious: "badge-suspicious",
        "Likely Safe": "badge-safe", Phishing: "badge-malicious", Legitimate: "badge-safe",
      };
      return map[sev] || "badge-info";
    },
    progressTone(score) {
      if (score >= 70) return "tone-success";
      if (score >= 40) return "tone-warning";
      return "tone-danger";
    },
    escapeHtml(str) {
      const div = document.createElement("div");
      div.textContent = str;
      return div.innerHTML;
    },
  };

  /* ------------------------------ Animated counters -------------------------- */
  function animateCounter(el, target, duration = 900, suffix = "") {
    if (!el) return;
    const startTime = performance.now();
    function step(now) {
      const progress = Math.min((now - startTime) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      const value = Math.round(target * eased);
      el.textContent = value + suffix;
      if (progress < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }
  window.animateCounter = animateCounter;

  /* ------------------------------ Scan history (localStorage) ---------------- */
  const HISTORY_KEY = "cyberforge-scan-history";
  const HISTORY_MAX = 25;

  function pushHistory(entry) {
    try {
      const list = getHistory();
      list.unshift({
        module: entry.module,
        target: entry.target,
        verdict: entry.verdict,
        severity: entry.severity || entry.verdict,
        time: new Date().toISOString(),
      });
      localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, HISTORY_MAX)));
    } catch (e) { /* storage unavailable — ignore */ }
  }

  function getHistory() {
    try {
      return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    } catch (e) {
      return [];
    }
  }

  function clearHistory() {
    localStorage.removeItem(HISTORY_KEY);
  }

  window.CFHistory = { push: pushHistory, get: getHistory, clear: clearHistory };

  /* ------------------------------ Global module search ------------------------ */
  function initGlobalSearch() {
    const input = document.getElementById("global-search");
    if (!input) return;
    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      document.querySelectorAll(".module-card[data-search], .tool-card[data-search]").forEach((card) => {
        const match = !q || card.dataset.search.toLowerCase().includes(q);
        card.classList.toggle("dimmed", !match && q.length > 0);
      });
    });
  }

  /* ------------------------------ PDF preview modal ---------------------------- */
  function initModal() {
    const overlay = document.getElementById("cf-modal-overlay");
    if (!overlay) return;
    overlay.querySelector(".cf-modal-close").addEventListener("click", closeModal);
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeModal(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });
  }

  function closeModal() {
    const overlay = document.getElementById("cf-modal-overlay");
    if (!overlay) return;
    overlay.classList.remove("open");
    const iframe = overlay.querySelector("iframe");
    if (iframe) iframe.src = "about:blank";
  }

  function previewPdf(url, title = "Report Preview") {
    const overlay = document.getElementById("cf-modal-overlay");
    if (!overlay) { window.open(url, "_blank"); return; }
    overlay.querySelector(".cf-modal-title").textContent = title;
    overlay.querySelector("iframe").src = url;
    const dl = overlay.querySelector("[data-modal-download]");
    if (dl) { dl.href = url; dl.setAttribute("download", ""); }
    overlay.classList.add("open");
  }
  window.CFModal = { preview: previewPdf, close: closeModal };

  /* ------------------------------ Search-in-page (result tables) -------------- */
  function initTableSearch() {
    document.querySelectorAll("[data-table-search]").forEach((input) => {
      const targetSel = input.getAttribute("data-table-search");
      const table = document.querySelector(targetSel);
      if (!table) return;
      input.addEventListener("input", () => {
        const q = input.value.trim().toLowerCase();
        table.querySelectorAll("tbody tr").forEach((row) => {
          row.style.display = !q || row.textContent.toLowerCase().includes(q) ? "" : "none";
        });
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initGlobalSearch();
    initModal();
    initTableSearch();
  });
})();
