document.addEventListener("DOMContentLoaded", () => {
  const {
    DEFAULT_BACKEND_URL,
    DEFAULT_SETTINGS,
    quickLocalCheck,
    getApiBaseUrls,
  } = window.PhishGuardDetector;

  const historyBody = document.getElementById("historyBody");
  const reportedBody = document.getElementById("reportedBody");
  const filterSelect = document.getElementById("filterSelect");
  const riskSelect = document.getElementById("riskSelect");
  const dateSelect = document.getElementById("dateSelect");
  const searchInput = document.getElementById("searchInput");
  const clearBtn = document.getElementById("clearHistoryBtn");
  const exportCsvBtn = document.getElementById("exportCsvBtn");
  const exportPdfBtn = document.getElementById("exportPdfBtn");
  const backBtn = document.getElementById("backBtn");
  const darkToggle = document.getElementById("darkModeToggle");
  const runDemoBtn = document.getElementById("runDemoBtn");
  const featuresModal = document.getElementById("featuresModal");
  const featuresBody = document.getElementById("featuresBody");
  const closeModal = document.getElementById("closeModal");
  const confirmModal = document.getElementById("confirmModal");
  const closeConfirm = document.getElementById("closeConfirm");
  const cancelClearBtn = document.getElementById("cancelClearBtn");
  const confirmClearBtn = document.getElementById("confirmClearBtn");
  const trustInput = document.getElementById("trustDomainInput");
  const addTrustBtn = document.getElementById("addTrustBtn");
  const trustedList = document.getElementById("trustedList");
  const blockInput = document.getElementById("blockDomainInput");
  const addBlockBtn = document.getElementById("addBlockBtn");
  const blockedList = document.getElementById("blockedList");
  const exportRulesBtn = document.getElementById("exportRulesBtn");
  const importRulesBtn = document.getElementById("importRulesBtn");
  const importRulesFile = document.getElementById("importRulesFile");
  const setEnabled = document.getElementById("setEnabled");
  const setContent = document.getElementById("setContent");
  const setLinkWarn = document.getElementById("setLinkWarn");
  const setNotify = document.getElementById("setNotify");
  const setAutoClose = document.getElementById("setAutoClose");
  const setAutoCloseSec = document.getElementById("setAutoCloseSec");
  const setBackendUrl = document.getElementById("setBackendUrl");
  const saveSettingsBtn = document.getElementById("saveSettingsBtn");
  const resetBackendBtn = document.getElementById("resetBackendBtn");
  const toastEl = document.getElementById("toast");

  let timelineChart = null;
  let pieChart = null;
  let signalsChart = null;
  let currentSettings = { ...DEFAULT_SETTINGS };

  const SOURCE_BADGES = {
    local: "Local",
    "local+api": "Local+API",
    api: "API",
    "domain-age": "Domain Age",
    feed: "Threat Feed",
    content: "Content",
    blocklist: "Blocklist",
    expanded: "Expanded",
    demo: "Demo",
  };

  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add("show");
    setTimeout(() => toastEl.classList.remove("show"), 2300);
  }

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
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  }

  function isDark() {
    return document.body.classList.contains("dark");
  }

  function applyChartTheme() {
    const textColor = isDark() ? "#d0d5dd" : "#333";
    const gridColor = isDark() ? "rgba(255,255,255,0.1)" : "rgba(0,0,0,0.08)";
    for (const ch of [timelineChart, signalsChart]) {
      if (!ch) continue;
      ch.options.scales.x.ticks.color = textColor;
      ch.options.scales.y.ticks.color = textColor;
      ch.options.scales.x.grid.color = gridColor;
      ch.options.scales.y.grid.color = gridColor;
      ch.update();
    }
    if (pieChart) {
      pieChart.options.plugins.legend.labels.color = textColor;
      if (pieChart.data.datasets?.[0]) {
        pieChart.data.datasets[0].borderColor = isDark() ? "#1e2128" : "#fff";
      }
      pieChart.update();
    }
  }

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

  runDemoBtn?.addEventListener("click", () => {
    const demoUrl = "http://paypal-verify-demo.fake/login";
    const localRes = quickLocalCheck(demoUrl);
    const detId = `det_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const record = {
      id: detId,
      url: demoUrl,
      reason: localRes.reason,
      probability: localRes.probability,
      rawScore: localRes.rawScore,
      prediction: "phishing",
      features: localRes.features,
      breakdown: localRes.breakdown,
      source: "demo",
      savedAt: Date.now(),
    };
    chrome.storage.local.get({ detectionRecords: {} }, (res) => {
      const records = { ...(res.detectionRecords || {}) };
      records[detId] = record;
      chrome.storage.local.set({ detectionRecords: records, lastDetection: record }, () => {
        chrome.tabs.create({
          url: `${chrome.runtime.getURL("simple_warning.html")}?id=${encodeURIComponent(detId)}`,
        });
      });
    });
  });

  function render() {
    chrome.storage.local.get(
      ["phishingHistory", "reportedSites", "totalScanned", "totalBlocked", "trustedDomains", "blockedDomains"],
      (res) => {
        const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
        const reported = Array.isArray(res.reportedSites) ? res.reportedSites : [];
        const trusted = Array.isArray(res.trustedDomains) ? res.trustedDomains : [];
        const blocked = Array.isArray(res.blockedDomains) ? res.blockedDomains : [];
        const totalBlocked = Math.max(Number(res.totalBlocked) || 0, history.length);
        const safeCount = Number(res.totalScanned) || 0;

        updateStats(history, totalBlocked, safeCount + totalBlocked);
        updateCharts(history, totalBlocked, safeCount);
        updateTopDomains(history);
        renderDomainChips(trustedList, trusted, "trustedDomains", false);
        renderDomainChips(blockedList, blocked, "blockedDomains", true);
        renderHistory(history);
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

    // 1. Daily Threats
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
      if (timelineChart) { timelineChart.data = tData; timelineChart.update(); }
      else {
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

    // 2. Doughnut Breakdown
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
        pieChart.data.datasets[0].borderColor = isDark() ? "#1e2128" : "#fff";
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

    // 3. Top Triggered Signals
    const sigCtx = document.getElementById("signalsChart")?.getContext("2d");
    if (sigCtx) {
      const sigCounts = {};
      for (const h of history) {
        if (Array.isArray(h.breakdown) && h.breakdown.length) {
          for (const b of h.breakdown) {
            sigCounts[b.signal] = (sigCounts[b.signal] || 0) + 1;
          }
        } else if (h.features && typeof h.features === "object") {
          for (const k of ["Suspicious TLD", "Brand Spoofing", "Typosquatting", "Fake Domain Embed", "IP Address as Host", "Form Action Mismatch"]) {
            const v = String(h.features[k] || "");
            if (v && v !== "No" && v !== "None" && v !== "0") sigCounts[k] = (sigCounts[k] || 0) + 1;
          }
        }
      }
      const topSigs = Object.entries(sigCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
      const sData = {
        labels: topSigs.length ? topSigs.map((x) => x[0]) : ["No data"],
        datasets: [{
          label: "Hits",
          data: topSigs.length ? topSigs.map((x) => x[1]) : [0],
          backgroundColor: "#1565c0",
          borderRadius: 5,
        }],
      };
      if (signalsChart) { signalsChart.data = sData; signalsChart.update(); }
      else {
        signalsChart = new Chart(sigCtx, {
          type: "bar",
          data: sData,
          options: {
            indexAxis: "y",
            responsive: true,
            plugins: { legend: { display: false } },
            scales: {
              x: { beginAtZero: true, ticks: { precision: 0, color: textColor }, grid: { color: gridColor } },
              y: { ticks: { color: textColor }, grid: { color: gridColor } },
            },
          },
        });
      }
    }
  }

  function updateTopDomains(history) {
    const counts = {};
    history.forEach((h) => {
      try {
        const host = new URL(h.url).hostname.toLowerCase();
        counts[host] = (counts[host] || 0) + 1;
      } catch (_) {}
    });
    const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 5);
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

  function renderDomainChips(container, list, storageKey, isBlock) {
    if (!container) return;
    container.textContent = "";
    if (!list.length) {
      const empty = document.createElement("span");
      empty.style.color = "#888";
      empty.style.fontSize = "12px";
      empty.textContent = isBlock ? "No custom blocked domains." : "No custom trusted domains.";
      container.appendChild(empty);
      return;
    }
    for (const domain of list) {
      const chip = document.createElement("span");
      chip.className = `chip ${isBlock ? "block" : ""}`;
      const lbl = document.createElement("span");
      lbl.textContent = domain;
      const rm = document.createElement("button");
      rm.textContent = "×";
      rm.title = `Remove ${domain}`;
      rm.addEventListener("click", () => {
        chrome.storage.local.get({ [storageKey]: [] }, (r) => {
          const next = (r[storageKey] || []).filter((d) => d !== domain);
          chrome.storage.local.set({ [storageKey]: next });
        });
      });
      chip.appendChild(lbl);
      chip.appendChild(rm);
      container.appendChild(chip);
    }
  }

  function addDomainToList(inputEl, storageKey, label) {
    let raw = (inputEl.value || "").trim().toLowerCase();
    if (!raw) return;
    try { if (raw.includes("://")) raw = new URL(raw).hostname.toLowerCase(); } catch (_) {}
    raw = raw.split("/")[0].trim();
    if (!raw || !/^[a-z0-9.-]+$/.test(raw) || raw.includes("..")) {
      showToast("Enter a valid domain (e.g. example.com)");
      return;
    }
    chrome.storage.local.get({ [storageKey]: [] }, (r) => {
      const next = Array.isArray(r[storageKey]) ? [...r[storageKey]] : [];
      if (!next.includes(raw)) next.push(raw);
      chrome.storage.local.set({ [storageKey]: next }, () => {
        inputEl.value = "";
        showToast(`${label}: ${raw}`);
      });
    });
  }

  function renderHistory(history) {
    const srcFilter = filterSelect?.value || "all";
    const riskFilter = riskSelect?.value || "all";
    const dateFilter = dateSelect?.value || "all";
    const search = (searchInput?.value || "").trim().toLowerCase();

    const now = Date.now();
    const todayStr = new Date().toDateString();

    let filtered = history.filter((h) => {
      if (srcFilter !== "all" && (h.source || "local") !== srcFilter && !(srcFilter === "local" && String(h.source || "").startsWith("local"))) return false;
      const prob = Number(h.probability ?? h.riskScore ?? 0);
      if (riskFilter === "high" && prob < 70) return false;
      if (riskFilter === "medium" && (prob < 40 || prob >= 70)) return false;
      if (riskFilter === "low" && prob >= 40) return false;
      if (dateFilter === "today" && (!h.time || new Date(h.time).toDateString() !== todayStr)) return false;
      if (dateFilter === "7d" && (!h.time || now - new Date(h.time).getTime() > 7 * 86400000)) return false;
      if (dateFilter === "30d" && (!h.time || now - new Date(h.time).getTime() > 30 * 86400000)) return false;
      if (search && !(h.url || "").toLowerCase().includes(search)) return false;
      return true;
    });
    filtered.sort((a, b) => new Date(b.time) - new Date(a.time));

    historyBody.textContent = "";
    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.style.textAlign = "center";
      td.style.color = "#888";
      td.style.padding = "18px";
      td.textContent = "No matching records";
      tr.appendChild(td);
      historyBody.appendChild(tr);
      return;
    }

    for (const entry of filtered) {
      const verdict = (entry.prediction || "phishing").toLowerCase();
      const prob = entry.probability ?? entry.riskScore ?? 0;
      const timeStr = entry.time ? new Date(entry.time).toLocaleString() : "—";
      const fullUrl = entry.url || "—";
      const shortUrl = fullUrl.length > 48 ? fullUrl.slice(0, 48) + "…" : fullUrl;
      const srcLabel = SOURCE_BADGES[entry.source] || "Local";

      const tr = document.createElement("tr");
      const tdTime = document.createElement("td");
      tdTime.style.whiteSpace = "nowrap";
      tdTime.textContent = timeStr;

      const tdUrl = document.createElement("td");
      tdUrl.title = fullUrl;
      tdUrl.textContent = shortUrl;

      const tdSrc = document.createElement("td");
      const srcBadge = document.createElement("span");
      srcBadge.className = "badge badge-src";
      srcBadge.textContent = srcLabel;
      tdSrc.appendChild(srcBadge);

      const tdVerdict = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge ${verdict === "phishing" ? "badge-phish" : "badge-safe"}`;
      badge.textContent = verdict === "phishing" ? "Phishing" : "Safe";
      tdVerdict.appendChild(badge);

      const tdRisk = document.createElement("td");
      tdRisk.textContent = `${prob}%`;

      const tdAct = document.createElement("td");
      tdAct.style.whiteSpace = "nowrap";
      const viewBtn = document.createElement("button");
      viewBtn.className = "act-btn";
      viewBtn.textContent = "View";
      viewBtn.addEventListener("click", () => openModal(entry));

      const rescanBtn = document.createElement("button");
      rescanBtn.className = "act-btn alt";
      rescanBtn.textContent = "Re-scan";
      rescanBtn.addEventListener("click", () => rescanUrl(entry.url));

      tdAct.appendChild(viewBtn);
      tdAct.appendChild(rescanBtn);
      tr.appendChild(tdTime);
      tr.appendChild(tdUrl);
      tr.appendChild(tdSrc);
      tr.appendChild(tdVerdict);
      tr.appendChild(tdRisk);
      tr.appendChild(tdAct);
      historyBody.appendChild(tr);
    }
  }

  async function rescanUrl(url) {
    if (!url || !/^https?:\/\//i.test(url)) return;
    const localRes = quickLocalCheck(url);
    let rec = {
      id: `rescan_${Date.now()}`,
      url,
      reason: localRes.reason,
      probability: localRes.probability,
      rawScore: localRes.rawScore,
      prediction: localRes.prediction,
      features: localRes.features,
      breakdown: localRes.breakdown,
      source: "local",
    };
    for (const base of getApiBaseUrls(currentSettings.backendUrl)) {
      try {
        const res = await fetch(`${base}/predict`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url }),
          signal: AbortSignal.timeout(7000),
        });
        if (res.ok) {
          const data = await res.json();
          rec = {
            ...rec,
            reason: data.reason || rec.reason,
            probability: Number(data.probability) || 0,
            rawScore: data.raw_score ?? data.probability,
            prediction: (data.prediction || rec.prediction).toLowerCase(),
            features: data.features || rec.features,
            breakdown: data.breakdown || rec.breakdown,
            source: "api",
          };
          break;
        }
      } catch (_) {}
    }
    chrome.storage.local.get({ detectionRecords: {} }, (r) => {
      const records = { ...(r.detectionRecords || {}) };
      records[rec.id] = { ...rec, savedAt: Date.now() };
      chrome.storage.local.set({ detectionRecords: records, lastDetection: rec }, () => {
        chrome.tabs.create({ url: `${chrome.runtime.getURL("details.html")}?id=${encodeURIComponent(rec.id)}` });
      });
    });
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
    for (const r of [...reported].sort((a, b) => new Date(b.time) - new Date(a.time))) {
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
  closeConfirm?.addEventListener("click", () => { confirmModal.style.display = "none"; });
  cancelClearBtn?.addEventListener("click", () => { confirmModal.style.display = "none"; });
  window.addEventListener("click", (e) => {
    if (e.target === featuresModal) featuresModal.style.display = "none";
    if (e.target === confirmModal) confirmModal.style.display = "none";
  });
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      featuresModal.style.display = "none";
      confirmModal.style.display = "none";
    }
  });

  addTrustBtn?.addEventListener("click", () => addDomainToList(trustInput, "trustedDomains", "Trusted"));
  addBlockBtn?.addEventListener("click", () => addDomainToList(blockInput, "blockedDomains", "Blocked"));

  // Export / Import rules JSON
  exportRulesBtn?.addEventListener("click", () => {
    chrome.storage.local.get({ trustedDomains: [], blockedDomains: [] }, (r) => {
      const payload = JSON.stringify({
        exportedAt: new Date().toISOString(),
        trustedDomains: r.trustedDomains || [],
        blockedDomains: r.blockedDomains || [],
      }, null, 2);
      const url = URL.createObjectURL(new Blob([payload], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `phishguard_rules_${Date.now()}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("Rules exported!");
    });
  });

  importRulesBtn?.addEventListener("click", () => importRulesFile?.click());
  importRulesFile?.addEventListener("change", () => {
    const file = importRulesFile.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || "{}"));
        const cleanList = (arr) => [...new Set((Array.isArray(arr) ? arr : [])
          .map((d) => String(d || "").trim().toLowerCase())
          .filter((d) => /^[a-z0-9.-]+$/.test(d) && !d.includes("..")))];
        chrome.storage.local.get({ trustedDomains: [], blockedDomains: [] }, (cur) => {
          const trustedDomains = [...new Set([...(cur.trustedDomains || []), ...cleanList(parsed.trustedDomains)])];
          const blockedDomains = [...new Set([...(cur.blockedDomains || []), ...cleanList(parsed.blockedDomains)])];
          chrome.storage.local.set({ trustedDomains, blockedDomains }, () => {
            showToast("Rules imported!");
            importRulesFile.value = "";
          });
        });
      } catch (_) {
        showToast("Invalid JSON rules file");
      }
    };
    reader.readAsText(file);
  });

  // Settings
  chrome.storage.local.get({ settings: DEFAULT_SETTINGS }, (res) => {
    currentSettings = { ...DEFAULT_SETTINGS, ...(res.settings || {}) };
    if (setEnabled) setEnabled.checked = currentSettings.enabled;
    if (setContent) setContent.checked = currentSettings.contentAnalysisEnabled;
    if (setLinkWarn) setLinkWarn.checked = currentSettings.linkHighlightEnabled !== false;
    if (setNotify) setNotify.checked = currentSettings.notificationsEnabled;
    if (setAutoClose) setAutoClose.checked = currentSettings.autoCloseWarning;
    if (setAutoCloseSec) setAutoCloseSec.value = String(currentSettings.autoCloseSeconds);
    if (setBackendUrl) setBackendUrl.value = currentSettings.backendUrl;
  });

  saveSettingsBtn?.addEventListener("click", async () => {
    const backendUrl = (setBackendUrl.value || DEFAULT_BACKEND_URL).trim().replace(/\/+$/, "");
    if (!/^https?:\/\//i.test(backendUrl)) {
      showToast("Backend URL must start with http:// or https://");
      return;
    }
    const defaultOrigins = [DEFAULT_BACKEND_URL, "http://127.0.0.1:5000", "http://localhost:5000"];
    if (!defaultOrigins.some((o) => backendUrl.startsWith(o)) && chrome.permissions?.request) {
      try { await chrome.permissions.request({ origins: [`${new URL(backendUrl).origin}/*`] }); } catch (_) {}
    }
    const settings = {
      enabled: Boolean(setEnabled.checked),
      contentAnalysisEnabled: Boolean(setContent.checked),
      linkHighlightEnabled: Boolean(setLinkWarn.checked),
      notificationsEnabled: Boolean(setNotify.checked),
      autoCloseWarning: Boolean(setAutoClose.checked),
      autoCloseSeconds: Math.max(5, Math.min(120, Number(setAutoCloseSec.value) || 15)),
      backendUrl,
    };
    currentSettings = settings;
    chrome.storage.local.set({ settings }, () => {
      showToast("Settings saved!");
      chrome.runtime.sendMessage({ action: "pingBackend" }).catch(() => {});
    });
  });

  resetBackendBtn?.addEventListener("click", () => {
    if (setBackendUrl) setBackendUrl.value = DEFAULT_BACKEND_URL;
  });

  // Export CSV / PDF
  exportCsvBtn?.addEventListener("click", () => {
    chrome.storage.local.get(["phishingHistory"], (res) => {
      const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
      if (!history.length) return showToast("No history to export.");
      const lines = ["Time,URL,Source,Prediction,Risk Score,Reason"];
      for (const h of history) {
        lines.push([
          csvCell(h.time ? new Date(h.time).toLocaleString() : ""),
          csvCell(h.url || ""),
          csvCell(h.source || "local"),
          csvCell(h.prediction || "phishing"),
          csvCell(h.probability ?? h.riskScore ?? 0),
          csvCell(h.reason || ""),
        ].join(","));
      }
      const blobUrl = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" }));
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = `phishguard_${Date.now()}.csv`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
      showToast("CSV exported!");
    });
  });

  exportPdfBtn?.addEventListener("click", () => {
    chrome.storage.local.get(["phishingHistory"], (res) => {
      const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
      if (!history.length) return showToast("No history to export.");
      const rowsHtml = history.map((h) => `<tr>
        <td>${escapeHtml(h.time ? new Date(h.time).toLocaleString() : "")}</td>
        <td>${escapeHtml(h.url || "")}</td>
        <td>${escapeHtml(SOURCE_BADGES[h.source] || "Local")}</td>
        <td>${escapeHtml(h.prediction || "phishing")}</td>
        <td>${escapeHtml(h.probability ?? h.riskScore ?? 0)}%</td>
        <td>${escapeHtml(h.reason || "")}</td>
      </tr>`).join("");
      const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>PhishGuard Report</title>
        <style>body{font-family:Arial,sans-serif;padding:20px}h2{color:#1a237e}table{width:100%;border-collapse:collapse;font-size:12px}th,td{border:1px solid #ddd;padding:7px;word-break:break-word;text-align:left}th{background:#e8eaf6;color:#1a237e}</style>
        </head><body><h2>PhishGuard — Threat Report</h2>
        <p>Generated: ${escapeHtml(new Date().toLocaleString())}</p>
        <table><thead><tr><th>Time</th><th>URL</th><th>Source</th><th>Verdict</th><th>Risk</th><th>Reason</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
      const w = window.open("", "_blank");
      if (!w) return showToast("Popup blocked — allow popups to export PDF.");
      w.document.open();
      w.document.write(html);
      w.document.close();
      w.focus();
      w.print();
    });
  });

  clearBtn?.addEventListener("click", () => { confirmModal.style.display = "block"; });
  confirmClearBtn?.addEventListener("click", () => {
    chrome.storage.local.remove(
      ["phishingHistory", "totalScanned", "totalBlocked", "detectionRecords", "lastDetection"],
      () => {
        confirmModal.style.display = "none";
        showToast("History cleared");
        render();
      }
    );
  });

  for (const el of [filterSelect, riskSelect, dateSelect]) {
    el?.addEventListener("change", render);
  }
  searchInput?.addEventListener("input", render);

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && (changes.phishingHistory || changes.reportedSites || changes.totalScanned || changes.totalBlocked || changes.trustedDomains || changes.blockedDomains)) {
      render();
    }
  });

  if (window.location.hash === "#settings") {
    setTimeout(() => document.getElementById("settings")?.scrollIntoView({ behavior: "smooth" }), 200);
  }

  render();
});
