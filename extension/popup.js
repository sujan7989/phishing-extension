document.addEventListener("DOMContentLoaded", () => {
  const {
    DEFAULT_SETTINGS,
    isSafeDomain,
    isLoopbackHost,
    isInternalUrl,
    normalizeUrl,
    quickLocalCheck,
    getApiBaseUrls,
  } = window.PhishGuardDetector;

  const resultDiv = document.getElementById("result");
  const signalsEl = document.getElementById("contentSignals");
  const statusEl = document.getElementById("onlineStatus");
  const toggleEl = document.getElementById("protectionToggle");
  const dashBtn = document.getElementById("openDashboard");
  const reportBtn = document.getElementById("reportBtn");
  const analysisBtn = document.getElementById("analysisBtn");
  const scanInput = document.getElementById("scanInput");
  const scanBtn = document.getElementById("scanBtn");
  const scanResult = document.getElementById("scanResult");
  const statBlocked = document.getElementById("statBlocked");
  const statWeek = document.getElementById("statWeek");
  const statToday = document.getElementById("statToday");

  const sessionStore = chrome.storage.session || chrome.storage.local;
  let currentSettings = { ...DEFAULT_SETTINGS };
  let activeTabUrl = "";
  let activeTabId = null;
  let lastScanRecord = null;

  function setStatusIndicator(online) {
    if (!statusEl) return;
    if (online === true) {
      statusEl.textContent = "🟢 API Online · Protected";
      statusEl.style.color = "#c8e6c9";
    } else if (online === false) {
      statusEl.textContent = "🟠 Local Mode · Protected";
      statusEl.style.color = "#ffe0b2";
    } else {
      statusEl.textContent = "Checking status...";
      statusEl.style.color = "#e3f2fd";
    }
  }

  function renderResultBox(container, cls, titleText, metaText) {
    if (!container) return;
    container.className = `result-box ${cls}`;
    container.textContent = "";
    const title = document.createElement("strong");
    title.textContent = titleText;
    container.appendChild(title);
    if (metaText) {
      const meta = document.createElement("div");
      meta.className = "result-meta";
      meta.textContent = metaText;
      container.appendChild(meta);
    }
  }

  function renderScanBox(cls, titleText, metaText) {
    if (!scanResult) return;
    scanResult.className = `scan-result ${cls}`;
    scanResult.textContent = "";
    const strong = document.createElement("strong");
    strong.textContent = titleText;
    scanResult.appendChild(strong);
    if (metaText) {
      const meta = document.createElement("div");
      meta.style.marginTop = "3px";
      meta.textContent = metaText;
      scanResult.appendChild(meta);
    }
  }

  function renderContentSignals(tabId, tabUrl) {
    if (!signalsEl) return;
    signalsEl.style.display = "none";
    signalsEl.textContent = "";
    if (!tabId) return;

    sessionStore.get([`contentSignals_${tabId}`], (res) => {
      const entry = res?.[`contentSignals_${tabId}`];
      if (!entry || !entry.signals) return;
      if (entry.url && tabUrl && entry.url.split("#")[0] !== tabUrl.split("#")[0]) return;

      const s = entry.signals;
      const items = [];
      if (s.hasPasswordField) items.push("Password input detected on this page");
      if (s.formActionMismatch) items.push(`Form submits to external host: ${String(s.formActionMismatch)}`);
      if (s.hiddenIframes) items.push(`${Number(s.hiddenIframes)} hidden iframe(s) detected`);
      if (s.suspiciousScripts) items.push(`${Number(s.suspiciousScripts)} script(s) from suspicious TLDs`);
      if (s.titleSpoofing) items.push(`Page title mentions brand: ${String(s.titleSpoofing)}`);

      if (!items.length) return;
      const hdr = document.createElement("strong");
      hdr.textContent = "Page Signals:";
      signalsEl.appendChild(hdr);
      for (const txt of items) {
        const line = document.createElement("div");
        line.textContent = `• ${txt}`;
        signalsEl.appendChild(line);
      }
      signalsEl.style.display = "block";
    });
  }

  async function fetchPredict(url) {
    const baseUrls = getApiBaseUrls(currentSettings.backendUrl);
    for (const base of baseUrls) {
      try {
        const res = await fetch(`${base}/predict`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url }),
          signal: AbortSignal.timeout(7000),
        });
        if (res.ok) {
          chrome.storage.local.set({ backendOnline: true });
          setStatusIndicator(true);
          return await res.json();
        }
      } catch (_) {}
    }
    chrome.storage.local.set({ backendOnline: false });
    setStatusIndicator(false);
    throw new Error("Backend unreachable");
  }

  function isHostTrusted(rawUrl, trustedDomains) {
    try {
      const host = new URL(rawUrl).hostname.toLowerCase();
      return (trustedDomains || []).some((d) => {
        const clean = String(d || "").toLowerCase().trim();
        return clean && (host === clean || host.endsWith("." + clean));
      });
    } catch (_) {
      return false;
    }
  }

  function showAnalysisButton(record) {
    lastScanRecord = record;
    if (analysisBtn) analysisBtn.style.display = record ? "block" : "none";
  }

  async function inspectActiveTab(trustedDomains) {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs?.[0];
      if (!tab?.url) {
        renderResultBox(resultDiv, "safe", "No active tab found.", "");
        if (reportBtn) reportBtn.disabled = true;
        return;
      }

      activeTabUrl = tab.url;
      activeTabId = tab.id;

      // If viewing PhishGuard's own warning/details page, show that record
      const extPrefix = chrome.runtime.getURL("");
      if (activeTabUrl.startsWith(extPrefix)) {
        renderResultBox(resultDiv, "safe", "PhishGuard internal page", "Real-time protection is active.");
        if (reportBtn) reportBtn.disabled = true;
        return;
      }

      if (isInternalUrl(activeTabUrl)) {
        renderResultBox(resultDiv, "safe", "Browser internal page", "No phishing scan needed.");
        if (reportBtn) reportBtn.disabled = true;
        return;
      }

      if (!currentSettings.enabled) {
        renderResultBox(resultDiv, "paused", "Protection Paused", "Toggle the switch above to resume real-time blocking.");
        return;
      }

      let hostname = "";
      try { hostname = new URL(activeTabUrl).hostname.toLowerCase(); } catch (_) {}

      if (isLoopbackHost(hostname)) {
        renderResultBox(resultDiv, "safe", "Local Development Host", `${hostname} is exempt from blocking.`);
        renderContentSignals(activeTabId, activeTabUrl);
        return;
      }

      if (isSafeDomain(hostname)) {
        renderResultBox(resultDiv, "safe", "Trusted Site", `${hostname} is on the verified safe list.`);
        renderContentSignals(activeTabId, activeTabUrl);
        return;
      }

      if (isHostTrusted(activeTabUrl, trustedDomains)) {
        renderResultBox(resultDiv, "safe", "User-Trusted Site", `${hostname} is in your trusted domains list.`);
        renderContentSignals(activeTabId, activeTabUrl);
        return;
      }

      // Run instant local check first
      const localRes = quickLocalCheck(activeTabUrl);
      const localCls = localRes.isPhishing ? "phishing" : localRes.probability >= 30 ? "suspicious" : "safe";
      renderResultBox(
        resultDiv,
        localCls,
        localRes.isPhishing ? "Phishing Detected" : localRes.probability >= 30 ? "Proceed With Caution" : "Looks Safe",
        `Risk Score: ${localRes.probability}% · ${localRes.reason}`
      );
      showAnalysisButton({
        id: `popup_${Date.now()}`,
        url: activeTabUrl,
        reason: localRes.reason,
        probability: localRes.probability,
        prediction: localRes.prediction,
        features: localRes.features,
      });
      renderContentSignals(activeTabId, activeTabUrl);

      // Enrich with backend (domain age + latest heuristic engine)
      try {
        const data = await fetchPredict(activeTabUrl);
        const prediction = (data.prediction || "legitimate").toLowerCase();
        const prob = Number(data.probability) || 0;
        const cls = prediction === "phishing" ? "phishing" : prob >= 30 ? "suspicious" : "safe";
        const label = prediction === "phishing" ? "Phishing Detected" : prob >= 30 ? "Proceed With Caution" : "Legitimate Site";
        renderResultBox(resultDiv, cls, label, `Risk Score: ${prob}% · ${data.reason || "No threats detected"}`);
        showAnalysisButton({
          id: `popup_${Date.now()}`,
          url: activeTabUrl,
          reason: data.reason || localRes.reason,
          probability: prob,
          prediction,
          features: data.features || localRes.features,
        });
      } catch (_) {
        // Local result is already displayed
      }
    });
  }

  // Load initial state
  chrome.storage.local.get(
    ["settings", "backendOnline", "phishingHistory", "totalBlocked", "trustedDomains"],
    (res) => {
      currentSettings = { ...DEFAULT_SETTINGS, ...(res.settings || {}) };
      if (toggleEl) toggleEl.checked = currentSettings.enabled;
      setStatusIndicator(res.backendOnline);

      const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
      const now = new Date();
      const todayStr = now.toDateString();
      const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
      const total = Math.max(Number(res.totalBlocked) || 0, history.length);
      const today = history.filter((h) => h.time && new Date(h.time).toDateString() === todayStr).length;
      const week = history.filter((h) => h.time && new Date(h.time) >= weekAgo).length;

      if (statBlocked) statBlocked.textContent = String(total);
      if (statWeek) statWeek.textContent = String(week);
      if (statToday) statToday.textContent = String(today);

      inspectActiveTab(res.trustedDomains || []);
    }
  );

  // Toggle protection
  toggleEl?.addEventListener("change", () => {
    currentSettings = { ...currentSettings, enabled: toggleEl.checked };
    chrome.storage.local.set({ settings: currentSettings }, () => {
      chrome.storage.local.get({ trustedDomains: [] }, (r) => {
        inspectActiveTab(r.trustedDomains);
      });
    });
  });

  // Manual URL scan (always produces a real result via local + backend)
  async function runManualScan() {
    const raw = (scanInput.value || "").trim();
    if (!raw) return;

    const { url: normalized, error } = normalizeUrl(raw);
    if (error || !normalized) {
      renderScanBox("phishing", "Invalid URL", error || "Please enter an http:// or https:// URL.");
      return;
    }

    scanBtn.disabled = true;
    const localRes = quickLocalCheck(normalized);
    renderScanBox(
      localRes.isPhishing ? "phishing" : "safe",
      `${localRes.isPhishing ? "Phishing" : "Legitimate"} — ${localRes.probability}% risk`,
      `${localRes.reason} (checking API...)`
    );
    showAnalysisButton({
      id: `scan_${Date.now()}`,
      url: normalized,
      reason: localRes.reason,
      probability: localRes.probability,
      prediction: localRes.prediction,
      features: localRes.features,
    });

    try {
      const data = await fetchPredict(normalized);
      const prediction = (data.prediction || "legitimate").toLowerCase();
      const prob = Number(data.probability) || 0;
      renderScanBox(
        prediction === "phishing" ? "phishing" : "safe",
        `${prediction === "phishing" ? "Phishing" : "Legitimate"} — ${prob}% risk`,
        data.reason || "Analysis complete"
      );
      showAnalysisButton({
        id: `scan_${Date.now()}`,
        url: normalized,
        reason: data.reason || localRes.reason,
        probability: prob,
        prediction,
        features: data.features || localRes.features,
      });
    } catch (_) {
      renderScanBox(
        localRes.isPhishing ? "phishing" : "safe",
        `${localRes.isPhishing ? "Phishing" : "Legitimate"} — ${localRes.probability}% risk`,
        `${localRes.reason} (local mode)`
      );
    } finally {
      scanBtn.disabled = false;
    }
  }

  scanBtn?.addEventListener("click", runManualScan);
  scanInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runManualScan();
  });

  // View AI Analysis
  analysisBtn?.addEventListener("click", () => {
    if (!lastScanRecord) return;
    chrome.storage.local.get({ detectionRecords: {} }, (res) => {
      const records = res.detectionRecords && typeof res.detectionRecords === "object"
        ? { ...res.detectionRecords }
        : {};
      records[lastScanRecord.id] = { ...lastScanRecord, savedAt: Date.now() };
      chrome.storage.local.set({ detectionRecords: records, lastDetection: lastScanRecord }, () => {
        chrome.tabs.create({
          url: `${chrome.runtime.getURL("details.html")}?id=${encodeURIComponent(lastScanRecord.id)}`,
        });
        window.close();
      });
    });
  });

  // Open Dashboard in a NEW tab
  dashBtn?.addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
    window.close();
  });

  // Report current site
  reportBtn?.addEventListener("click", () => {
    if (!activeTabUrl || isInternalUrl(activeTabUrl)) return;
    reportBtn.disabled = true;
    reportBtn.textContent = "Reporting...";
    chrome.runtime.sendMessage({ action: "reportSite", url: activeTabUrl }, (resp) => {
      if (resp?.success && resp.backendSaved) {
        reportBtn.textContent = "Reported to Server";
      } else if (resp?.success) {
        reportBtn.textContent = "Saved Locally (Offline)";
      } else {
        reportBtn.textContent = "Report Failed";
      }
      setTimeout(() => {
        reportBtn.textContent = "Report This Site";
        reportBtn.disabled = false;
      }, 2200);
    });
  });
});
