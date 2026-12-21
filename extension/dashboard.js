document.addEventListener("DOMContentLoaded", () => {
  const { DEFAULT_BACKEND_URL, DEFAULT_SETTINGS } = window.PhishGuardDetector;

  const historyBody = document.getElementById("historyBody");
  const reportedBody = document.getElementById("reportedBody");
  const filterSelect = document.getElementById("filterSelect");
  const searchInput = document.getElementById("searchInput");
  const clearBtn = document.getElementById("clearHistoryBtn");
  const exportCsvBtn = document.getElementById("exportCsvBtn");
  const exportPdfBtn = document.getElementById("exportPdfBtn");
  const backBtn = document.getElementById("backBtn");
  const darkToggle = document.getElementById("darkModeToggle");
  const featuresModal = document.getElementById("featuresModal");
  const featuresBody = document.getElementById("featuresBody");
  const closeModal = document.getElementById("closeModal");
  const trustInput = document.getElementById("trustDomainInput");
  const addTrustBtn = document.getElementById("addTrustBtn");
  const trustedList = document.getElementById("trustedList");
  const setEnabled = document.getElementById("setEnabled");
  const setContent = document.getElementById("setContent");
  const setNotify = document.getElementById("setNotify");
  const setAutoClose = document.getElementById("setAutoClose");
  const setAutoCloseSec = document.getElementById("setAutoCloseSec");
  const setBackendUrl = document.getElementById("setBackendUrl");
  const saveSettingsBtn = document.getElementById("saveSettingsBtn");
  const resetBackendBtn = document.getElementById("resetBackendBtn");
  const saveMsg = document.getElementById("saveMsg");

  let timelineChart = null;
  let pieChart = null;

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function csvCell(val) {
    let s = String(val ?? "");
    // Guard against spreadsheet formula injection in CSV exports
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  }

  function isDark() {
    return document.body.classList.contains("dark");
  }

  function applyChartTheme() {
    const textColor = isDark() ? "#d0d5dd" : "#333";
    const gridColor = isDark() ? "rgba(255,255,255,0.1)" : "rgba(0,0,0,0.08)";
    if (timelineChart) {
      timelineChart.options.scales.x.ticks.color = textColor;
      timelineChart.options.scales.y.ticks.color = textColor;
      timelineChart.options.scales.x.grid.color = gridColor;
      timelineChart.options.scales.y.grid.color = gridColor;
      timelineChart.update();
    }
    if (pieChart) {
      pieChart.options.plugins.legend.labels.color = textColor;
      if (pieChart.data.datasets?.[0]) {
        pieChart.data.datasets[0].borderColor = isDark() ? "#1e2128" : "#fff";
      }
      pieChart.update();
    }
  }

  // Dark mode
  chrome.storage.local.get(["darkMode"], (res) => {
    if (res.darkMode) {
      document.body.classList.add("dark");
      darkToggle.textContent = "Light";
    }
  });
  darkToggle?.addEventListener("click", () => {
    const dark = document.body.classList.toggle("dark");
    darkToggle.textContent = dark ? "Light" : "Dark";
    chrome.storage.local.set({ darkMode: dark });
    applyChartTheme();
  });

  backBtn?.addEventListener("click", () => {
    if (window.history.length > 1) window.history.back();
    else window.close();
  });

  function render(filter = "all", search = "") {
    chrome.storage.local.get(
      ["phishingHistory", "reportedSites", "totalScanned", "totalBlocked", "trustedDomains"],
      (res) => {
        const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
        const reported = Array.isArray(res.reportedSites) ? res.reportedSites : [];
        const trusted = Array.isArray(res.trustedDomains) ? res.trustedDomains : [];
        const totalBlocked = Math.max(Number(res.totalBlocked) || 0, history.length);
        const safeCount = Number(res.totalScanned) || 0;
        const totalScanned = safeCount + totalBlocked;

        updateStats(history, totalBlocked, totalScanned);
        updateCharts(history, totalBlocked, safeCount);
        updateTopDomains(history);
        renderTrusted(trusted);
        renderHistory(history, filter, search);
        renderReported(reported);
      }
    );
  }

  function updateStats(history, totalBlocked, totalScanned) {
    const now = new Date();
    const today = now.toDateString();
    const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

    document.getElementById("totalThreats").textContent = String(totalBlocked);
    document.getElementById("todayThreats").textContent = String(
      history.filter((h) => h.time && new Date(h.time).toDateString() === today).length
    );
    document.getElementById("weekThreats").textContent = String(
      history.filter((h) => h.time && new Date(h.time) >= weekAgo).length
    );
    document.getElementById("totalScanned").textContent = String(totalScanned);
  }

  function updateCharts(history, totalBlocked, safeCount) {
    if (typeof Chart === "undefined") return;
    const textColor = isDark() ? "#d0d5dd" : "#333";
    const gridColor = isDark() ? "rgba(255,255,255,0.1)" : "rgba(0,0,0,0.08)";

    const timelineCtx = document.getElementById("timelineChart")?.getContext("2d");
    if (timelineCtx) {
      const days = [];
      const counts = [];
      for (let i = 6; i >= 0; i--) {
        const d = new Date();
        d.setDate(d.getDate() - i);
        days.push(d.toLocaleDateString("en-US", { month: "short", day: "numeric" }));
        const dateStr = d.toDateString();
        counts.push(history.filter((h) => h.time && new Date(h.time).toDateString() === dateStr).length);
      }
      const tData = {
        labels: days,
        datasets: [{
          label: "Threats Blocked",
          data: counts,
          borderColor: "#c62828",
          backgroundColor: "rgba(198,40,40,0.16)",
          tension: 0.35,
          fill: true,
          pointBackgroundColor: "#c62828",
          pointRadius: 4,
        }],
      };
      if (timelineChart) {
        timelineChart.data = tData;
        timelineChart.update();
      } else {
        timelineChart = new Chart(timelineCtx, {
          type: "line",
          data: tData,
          options: {
            responsive: true,
            plugins: { legend: { display: false } },
            scales: {
              x: { ticks: { color: textColor }, grid: { color: gridColor } },
              y: { beginAtZero: true, ticks: { precision: 0, color: textColor }, grid: { color: gridColor } },
            },
          },
        });
      }
    }

    const pieCtx = document.getElementById("pieChart")?.getContext("2d");
    if (pieCtx) {
      const pData = {
        labels: ["Threats Blocked", "Safe Sites"],
        datasets: [{
          data: [totalBlocked, safeCount],
          backgroundColor: ["#c62828", "#2e7d32"],
          borderWidth: 2,
          borderColor: isDark() ? "#1e2128" : "#fff",
        }],
      };
      if (pieChart) {
        pieChart.data = pData;
        pieChart.update();
      } else {
        pieChart = new Chart(pieCtx, {
          type: "doughnut",
          data: pData,
          options: {
            responsive: true,
            plugins: { legend: { position: "bottom", labels: { color: textColor } } },
            cutout: "60%",
          },
        });
      }
    }
  }

  function updateTopDomains(history) {
    const domainCount = {};
    history.forEach((h) => {
      try {
        const host = new URL(h.url).hostname.toLowerCase();
        domainCount[host] = (domainCount[host] || 0) + 1;
      } catch (_) {}
    });
    const sorted = Object.entries(domainCount).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const container = document.getElementById("topDomains");
    if (!container) return;
    container.textContent = "";

    if (!sorted.length) {
      const empty = document.createElement("span");
      empty.style.color = "#888";
      empty.style.fontSize = "13px";
      empty.textContent = "No threats blocked yet";
      container.appendChild(empty);
      return;
    }

    const max = sorted[0][1];
    for (const [domain, count] of sorted) {
      const row = document.createElement("div");
      row.className = "domain-row";

      const name = document.createElement("span");
      name.className = "domain-name";
      name.textContent = domain;
      name.title = domain;

      const barWrap = document.createElement("div");
      barWrap.className = "domain-bar-wrap";
      const bar = document.createElement("div");
      bar.className = "domain-bar";
      bar.style.width = `${Math.round((count / max) * 100)}%`;
      barWrap.appendChild(bar);

      const cnt = document.createElement("span");
      cnt.className = "domain-count";
      cnt.textContent = String(count);

      row.appendChild(name);
      row.appendChild(barWrap);
      row.appendChild(cnt);
      container.appendChild(row);
    }
  }

  function renderTrusted(trusted) {
    if (!trustedList) return;
    trustedList.textContent = "";
    if (!trusted.length) {
      const empty = document.createElement("span");
      empty.style.color = "#888";
      empty.style.fontSize = "12px";
      empty.textContent = "No custom trusted domains added yet.";
      trustedList.appendChild(empty);
      return;
    }
    for (const domain of trusted) {
      const chip = document.createElement("span");
      chip.className = "chip";
      const label = document.createElement("span");
      label.textContent = domain;
      const rm = document.createElement("button");
      rm.textContent = "×";
      rm.title = `Remove ${domain}`;
      rm.addEventListener("click", () => {
        chrome.storage.local.get({ trustedDomains: [] }, (r) => {
          const next = (r.trustedDomains || []).filter((d) => d !== domain);
          chrome.storage.local.set({ trustedDomains: next });
        });
      });
      chip.appendChild(label);
      chip.appendChild(rm);
      trustedList.appendChild(chip);
    }
  }

  function renderHistory(history, filter, search) {
    let filtered = [...history];
    if (filter === "phishing") {
      filtered = filtered.filter((h) => (h.prediction || "").toLowerCase() === "phishing");
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      filtered = filtered.filter((h) => (h.url || "").toLowerCase().includes(q));
    }
    filtered.sort((a, b) => new Date(b.time) - new Date(a.time));

    historyBody.textContent = "";
    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.style.textAlign = "center";
      td.style.color = "#888";
      td.style.padding = "18px";
      td.textContent = "No records found";
      tr.appendChild(td);
      historyBody.appendChild(tr);
      return;
    }

    for (const entry of filtered) {
      const verdict = (entry.prediction || "phishing").toLowerCase();
      const prob = entry.probability ?? entry.riskScore ?? 0;
      const timeStr = entry.time ? new Date(entry.time).toLocaleString() : "—";
      const fullUrl = entry.url || "—";
      const shortUrl = fullUrl.length > 55 ? fullUrl.slice(0, 55) + "…" : fullUrl;

      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.style.whiteSpace = "nowrap";
      tdTime.textContent = timeStr;

      const tdUrl = document.createElement("td");
      tdUrl.title = fullUrl;
      tdUrl.textContent = shortUrl;

      const tdVerdict = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge ${verdict === "phishing" ? "badge-phish" : "badge-safe"}`;
      badge.textContent = verdict === "phishing" ? "Phishing" : "Safe";
      tdVerdict.appendChild(badge);

      const tdRisk = document.createElement("td");
      tdRisk.textContent = `${prob}%`;

      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.className = "feat-btn";
      btn.textContent = "View";
      btn.addEventListener("click", () => openModal(entry));
      tdAct.appendChild(btn);

      tr.appendChild(tdTime);
      tr.appendChild(tdUrl);
      tr.appendChild(tdVerdict);
      tr.appendChild(tdRisk);
      tr.appendChild(tdAct);
      historyBody.appendChild(tr);
    }
  }

  function renderReported(reported) {
    reportedBody.textContent = "";
    if (!reported.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 3;
      td.style.textAlign = "center";
      td.style.color = "#888";
      td.style.padding = "16px";
      td.textContent = "No reported sites";
      tr.appendChild(td);
      reportedBody.appendChild(tr);
      return;
    }

    const sorted = [...reported].sort((a, b) => new Date(b.time) - new Date(a.time));
    for (const r of sorted) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.style.whiteSpace = "nowrap";
      tdTime.textContent = r.time ? new Date(r.time).toLocaleString() : "—";

      const tdUrl = document.createElement("td");
      tdUrl.textContent = r.url || "—";

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      const status = r.status || "Reported";
      badge.className = `badge ${status === "Synced" ? "badge-safe" : status === "Pending" ? "badge-pend" : "badge-phish"}`;
      badge.textContent = status;
      tdStatus.appendChild(badge);

      tr.appendChild(tdTime);
      tr.appendChild(tdUrl);
      tr.appendChild(tdStatus);
      reportedBody.appendChild(tr);
    }
  }

  function openModal(entry) {
    featuresBody.textContent = "";
    const f = entry?.features || {};
    const keys = Object.keys(f);
    if (!keys.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 2;
      td.style.textAlign = "center";
      td.style.color = "#888";
      td.textContent = "No features available";
      tr.appendChild(td);
      featuresBody.appendChild(tr);
    } else {
      for (const k of keys) {
        const v = f[k];
        const tr = document.createElement("tr");
        const tdK = document.createElement("td");
        const strong = document.createElement("strong");
        strong.textContent = k;
        tdK.appendChild(strong);
        const tdV = document.createElement("td");
        tdV.textContent = typeof v === "object" ? JSON.stringify(v) : String(v);
        tr.appendChild(tdK);
        tr.appendChild(tdV);
        featuresBody.appendChild(tr);
      }
    }
    featuresModal.style.display = "block";
  }

  closeModal?.addEventListener("click", () => { featuresModal.style.display = "none"; });
  window.addEventListener("click", (e) => { if (e.target === featuresModal) featuresModal.style.display = "none"; });
  window.addEventListener("keydown", (e) => { if (e.key === "Escape") featuresModal.style.display = "none"; });

  // Trusted domain add
  addTrustBtn?.addEventListener("click", () => {
    let raw = (trustInput.value || "").trim().toLowerCase();
    if (!raw) return;
    try {
      if (raw.includes("://")) raw = new URL(raw).hostname.toLowerCase();
    } catch (_) {}
    raw = raw.split("/")[0].trim();
    if (!raw || !/^[a-z0-9.-]+$/.test(raw)) {
      alert("Please enter a valid domain name (e.g. example.com).");
      return;
    }
    chrome.storage.local.get({ trustedDomains: [] }, (r) => {
      const next = Array.isArray(r.trustedDomains) ? [...r.trustedDomains] : [];
      if (!next.includes(raw)) next.push(raw);
      chrome.storage.local.set({ trustedDomains: next }, () => { trustInput.value = ""; });
    });
  });

  // Load settings
  chrome.storage.local.get({ settings: DEFAULT_SETTINGS }, (res) => {
    const s = { ...DEFAULT_SETTINGS, ...(res.settings || {}) };
    if (setEnabled) setEnabled.checked = s.enabled;
    if (setContent) setContent.checked = s.contentAnalysisEnabled;
    if (setNotify) setNotify.checked = s.notificationsEnabled;
    if (setAutoClose) setAutoClose.checked = s.autoCloseWarning;
    if (setAutoCloseSec) setAutoCloseSec.value = String(s.autoCloseSeconds);
    if (setBackendUrl) setBackendUrl.value = s.backendUrl;
  });

  function showSavedMessage(text) {
    if (!saveMsg) return;
    saveMsg.textContent = text;
    setTimeout(() => { saveMsg.textContent = ""; }, 2200);
  }

  saveSettingsBtn?.addEventListener("click", async () => {
    let backendUrl = (setBackendUrl.value || DEFAULT_BACKEND_URL).trim().replace(/\/+$/, "");
    if (!/^https?:\/\//i.test(backendUrl)) {
      alert("Backend URL must start with http:// or https://");
      return;
    }

    // Request optional host permission for custom non-default backends
    const defaultOrigins = [
      DEFAULT_BACKEND_URL,
      "http://127.0.0.1:5000",
      "http://localhost:5000",
    ];
    if (!defaultOrigins.some((o) => backendUrl.startsWith(o)) && chrome.permissions?.request) {
      try {
        const originPattern = `${new URL(backendUrl).origin}/*`;
        await chrome.permissions.request({ origins: [originPattern] });
      } catch (_) {}
    }

    const sec = Math.max(5, Math.min(120, Number(setAutoCloseSec.value) || 15));
    const settings = {
      enabled: Boolean(setEnabled.checked),
      contentAnalysisEnabled: Boolean(setContent.checked),
      notificationsEnabled: Boolean(setNotify.checked),
      autoCloseWarning: Boolean(setAutoClose.checked),
      autoCloseSeconds: sec,
      backendUrl,
    };
    chrome.storage.local.set({ settings }, () => {
      showSavedMessage("Saved!");
      chrome.runtime.sendMessage({ action: "pingBackend" }).catch(() => {});
    });
  });

  resetBackendBtn?.addEventListener("click", () => {
    if (setBackendUrl) setBackendUrl.value = DEFAULT_BACKEND_URL;
  });

  // Export CSV (RFC 4180 + formula injection safe)
  exportCsvBtn?.addEventListener("click", () => {
    chrome.storage.local.get(["phishingHistory"], (res) => {
      const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
      if (!history.length) return alert("No history to export.");
      const lines = ["Time,URL,Prediction,Risk Score,Reason"];
      for (const h of history) {
        lines.push([
          csvCell(h.time ? new Date(h.time).toLocaleString() : ""),
          csvCell(h.url || ""),
          csvCell(h.prediction || "phishing"),
          csvCell(h.probability ?? h.riskScore ?? 0),
          csvCell(h.reason || ""),
        ].join(","));
      }
      const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = `phishguard_${Date.now()}.csv`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
    });
  });

  // Export PDF (HTML-escaped + popup-blocker safe)
  exportPdfBtn?.addEventListener("click", () => {
    chrome.storage.local.get(["phishingHistory"], (res) => {
      const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
      if (!history.length) return alert("No history to export.");
      const rowsHtml = history
        .map((h) => {
          const t = h.time ? new Date(h.time).toLocaleString() : "";
          return `<tr>
            <td>${escapeHtml(t)}</td>
            <td>${escapeHtml(h.url || "")}</td>
            <td>${escapeHtml(h.prediction || "phishing")}</td>
            <td>${escapeHtml(h.probability ?? h.riskScore ?? 0)}%</td>
            <td>${escapeHtml(h.reason || "")}</td>
          </tr>`;
        })
        .join("");
      const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>PhishGuard Report</title>
        <style>body{font-family:Arial,sans-serif;padding:20px}h2{color:#1a237e}table{width:100%;border-collapse:collapse;font-size:12px}th,td{border:1px solid #ddd;padding:7px;word-break:break-word;text-align:left}th{background:#e8eaf6;color:#1a237e}</style>
        </head><body><h2>PhishGuard — Threat Report</h2>
        <p>Generated: ${escapeHtml(new Date().toLocaleString())}</p>
        <table><thead><tr><th>Time</th><th>URL</th><th>Verdict</th><th>Risk</th><th>Reason</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
      const w = window.open("", "_blank");
      if (!w) {
        alert("Popup blocked — please allow popups for this extension page to export PDF.");
        return;
      }
      w.document.open();
      w.document.write(html);
      w.document.close();
      w.focus();
      w.print();
    });
  });

  clearBtn?.addEventListener("click", () => {
    if (confirm("Clear all scan history and counters?")) {
      chrome.storage.local.remove(
        ["phishingHistory", "totalScanned", "totalBlocked", "detectionRecords", "lastDetection"],
        () => render(filterSelect.value, searchInput.value)
      );
    }
  });

  filterSelect?.addEventListener("change", () => render(filterSelect.value, searchInput.value));
  searchInput?.addEventListener("input", () => render(filterSelect.value, searchInput.value));

  chrome.storage.onChanged.addListener((changes, area) => {
    if (
      area === "local" &&
      (changes.phishingHistory ||
        changes.reportedSites ||
        changes.totalScanned ||
        changes.totalBlocked ||
        changes.trustedDomains)
    ) {
      render(filterSelect.value, searchInput.value);
    }
  });

  render();
});
