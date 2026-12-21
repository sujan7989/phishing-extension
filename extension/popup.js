document.addEventListener("DOMContentLoaded", () => {
  const {
    DEFAULT_SETTINGS,
    isSafeDomain,
    isShortenerUrl,
    isLoopbackHost,
    isInternalUrl,
    normalizeUrl,
    quickLocalCheck,
    getApiBaseUrls,
  } = window.PhishGuardDetector;

  const CIRCUMFERENCE = 2 * Math.PI * 26;

  const siteCard = document.getElementById("siteCard");
  const gaugeArc = document.getElementById("gaugeArc");
  const gaugeNum = document.getElementById("gaugeNum");
  const resultTitle = document.getElementById("resultTitle");
  const resultHost = document.getElementById("resultHost");
  const resultReason = document.getElementById("resultReason");
  const quickTrustBtn = document.getElementById("quickTrustBtn");
  const signalsEl = document.getElementById("contentSignals");
  const statusEl = document.getElementById("onlineStatus");
  const toggleEl = document.getElementById("protectionToggle");
  const themeBtn = document.getElementById("themeBtn");
  const settingsBtn = document.getElementById("settingsBtn");
  const dashBtn = document.getElementById("openDashboard");
  const reportBtn = document.getElementById("reportBtn");
  const analysisBtn = document.getElementById("analysisBtn");
  const testDemoBtn = document.getElementById("testDemoBtn");
  const scanInput = document.getElementById("scanInput");
  const scanBtn = document.getElementById("scanBtn");
  const scanResult = document.getElementById("scanResult");
  const statBlocked = document.getElementById("statBlocked");
  const statWeek = document.getElementById("statWeek");
  const statToday = document.getElementById("statToday");

  const sessionStore = chrome.storage.session || chrome.storage.local;
  let currentSettings = { ...DEFAULT_SETTINGS };
  let activeTabUrl = "";
  let activeTabHost = "";
  let activeTabId = null;
  let lastScanRecord = null;
  let cachedLists = { trustedDomains: [], blockedDomains: [] };

  function setStatusIndicator(online) {
    if (!statusEl) return;
    if (online === true) statusEl.textContent = "🟢 API Online · Protected";
    else if (online === false) statusEl.textContent = "🟠 Local Mode · Protected";
    else statusEl.textContent = "Checking status...";
  }

  function applyTheme(dark) {
    document.body.classList.toggle("dark", Boolean(dark));
    if (themeBtn) themeBtn.textContent = dark ? "☀" : "☾";
  }

  function updateGauge(pct, cls) {
    const safePct = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
    const offset = CIRCUMFERENCE * (1 - safePct / 100);
    const color = cls === "paused"
      ? "#78909c"
      : safePct >= 55 ? "#c62828" : safePct >= 30 ? "#f57c00" : "#2e7d32";
    if (gaugeArc) {
      gaugeArc.style.strokeDashoffset = String(offset);
      gaugeArc.style.stroke = color;
    }
    if (gaugeNum) {
      gaugeNum.textContent = cls === "paused" ? "OFF" : `${safePct}%`;
      gaugeNum.style.color = color;
    }
  }

  function setSiteCard(cls, titleText, hostText, reasonText, pct, allowTrust = false) {
    if (siteCard) siteCard.className = `site-card ${cls}`;
    if (resultTitle) resultTitle.textContent = titleText;
    if (resultHost) resultHost.textContent = hostText || "—";
    if (resultReason) resultReason.textContent = reasonText || "";
    updateGauge(pct, cls);
    if (quickTrustBtn) {
      quickTrustBtn.style.display = allowTrust ? "inline-block" : "none";
      quickTrustBtn.textContent = `+ Trust ${hostText}`;
    }
  }

  function renderScanBox(cls, titleText, metaText, breakdown = []) {
    if (!scanResult) return;
    scanResult.className = `scan-result ${cls}`;
    scanResult.textContent = "";
    const strong = document.createElement("strong");
    strong.textContent = titleText;
    scanResult.appendChild(strong);
    if (metaText) {
      const meta = document.createElement("div");
      meta.style.marginTop = "2px";
      meta.textContent = metaText;
      scanResult.appendChild(meta);
    }
    if (Array.isArray(breakdown) && breakdown.length) {
      const row = document.createElement("div");
      row.className = "pill-row";
      for (const b of breakdown.slice(0, 3)) {
        const pill = document.createElement("span");
        pill.className = "pill";
        pill.textContent = `${b.signal} +${b.points}`;
        row.appendChild(pill);
      }
      scanResult.appendChild(row);
    }
  }

  function renderContentSignals(tabId, tabUrl) {
    if (!signalsEl) return;
    signalsEl.style.display = "none";
    signalsEl.textContent = "";
    if (!tabId) return;
    sessionStore.get([`contentSignals_${tabId}`], (res) => {
      const entry = res?.[`contentSignals_${tabId}`];
      if (!entry?.signals) return;
      if (entry.url && tabUrl && entry.url.split("#")[0] !== tabUrl.split("#")[0]) return;
      const s = entry.signals;
      const items = [];
      if (s.hasPasswordField) items.push("Password form detected");
      if (s.formActionMismatch) items.push(`Form submits to external host: ${String(s.formActionMismatch)}`);
      if (s.anchorMismatches) items.push(`${Number(s.anchorMismatches)} spoofed link(s): ${String(s.anchorSample || "")}`);
      if (s.hiddenIframes) items.push(`${Number(s.hiddenIframes)} hidden iframe(s)`);
      if (s.suspiciousScripts) items.push(`${Number(s.suspiciousScripts)} script(s) from suspicious TLDs`);
      if (s.titleSpoofing) items.push(`Page title mentions brand: ${String(s.titleSpoofing)}`);
      if (!items.length) return;
      const hdr = document.createElement("strong");
      hdr.textContent = "Live Page Signals:";
      signalsEl.appendChild(hdr);
      for (const txt of items) {
        const line = document.createElement("div");
        line.textContent = `• ${txt}`;
        signalsEl.appendChild(line);
      }
      signalsEl.style.display = "block";
    });
  }

  function matchesList(rawUrl, list) {
    try {
      const host = new URL(rawUrl).hostname.toLowerCase();
      return (list || []).some((d) => {
        const clean = String(d || "").toLowerCase().trim();
        return clean && (host === clean || host.endsWith("." + clean));
      });
    } catch (_) {
      return false;
    }
  }

  async function callApi(endpoint, payload) {
    const baseUrls = getApiBaseUrls(currentSettings.backendUrl);
    for (const base of baseUrls) {
      try {
        const res = await fetch(`${base}${endpoint}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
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

  function showAnalysisButton(record) {
    lastScanRecord = record;
    if (analysisBtn) analysisBtn.style.display = record ? "block" : "none";
  }

  function inspectActiveTab() {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs?.[0];
      if (!tab?.url) {
        setSiteCard("safe", "No active tab", "", "", 0);
        if (reportBtn) reportBtn.disabled = true;
        return;
      }

      activeTabUrl = tab.url;
      activeTabId = tab.id;
      const extPrefix = chrome.runtime.getURL("");

      if (activeTabUrl.startsWith(extPrefix)) {
        setSiteCard("safe", "PhishGuard Page", "extension", "Real-time protection is active.", 0);
        if (reportBtn) reportBtn.disabled = true;
        return;
      }

      if (isInternalUrl(activeTabUrl)) {
        setSiteCard("safe", "Browser Internal Page", "browser", "No phishing scan needed.", 0);
        if (reportBtn) reportBtn.disabled = true;
        return;
      }

      try { activeTabHost = new URL(activeTabUrl).hostname.toLowerCase(); } catch (_) { activeTabHost = ""; }

      if (!currentSettings.enabled) {
        setSiteCard("paused", "Protection Paused", activeTabHost, "Toggle switch above to resume.", 0);
        return;
      }

      if (isLoopbackHost(activeTabHost)) {
        setSiteCard("safe", "Local Dev Host", activeTabHost, "Exempt from phishing blocking.", 0);
        renderContentSignals(activeTabId, activeTabUrl);
        return;
      }

      if (matchesList(activeTabUrl, cachedLists.blockedDomains)) {
        setSiteCard("phishing", "Personal Blocklist", activeTabHost, "Domain blocked by your custom rule.", 100);
        return;
      }

      if (isSafeDomain(activeTabHost)) {
        setSiteCard("safe", "Verified Safe Site", activeTabHost, "On PhishGuard's trusted domain list.", 0);
        renderContentSignals(activeTabId, activeTabUrl);
        return;
      }

      if (matchesList(activeTabUrl, cachedLists.trustedDomains)) {
        setSiteCard("safe", "User-Trusted Site", activeTabHost, "On your personal trusted allowlist.", 0);
        renderContentSignals(activeTabId, activeTabUrl);
        return;
      }

      const localRes = quickLocalCheck(activeTabUrl);
      const localCls = localRes.isPhishing ? "phishing" : localRes.probability >= 30 ? "suspicious" : "safe";
      setSiteCard(
        localCls,
        localRes.isPhishing ? "Phishing Risk!" : localRes.probability >= 30 ? "Caution" : "Looks Safe",
        activeTabHost,
        localRes.reason,
        localRes.probability,
        !localRes.isPhishing
      );
      showAnalysisButton({
        id: `popup_${Date.now()}`,
        url: activeTabUrl,
        reason: localRes.reason,
        probability: localRes.probability,
        rawScore: localRes.rawScore,
        prediction: localRes.prediction,
        features: localRes.features,
        breakdown: localRes.breakdown,
        source: "local",
      });
      renderContentSignals(activeTabId, activeTabUrl);

      try {
        const data = await callApi("/predict", { url: activeTabUrl });
        const prediction = (data.prediction || "legitimate").toLowerCase();
        const prob = Number(data.probability) || 0;
        const cls = prediction === "phishing" ? "phishing" : prob >= 30 ? "suspicious" : "safe";
        setSiteCard(
          cls,
          prediction === "phishing" ? "Phishing Detected" : prob >= 30 ? "Proceed With Caution" : "Legitimate Site",
          activeTabHost,
          data.reason || "No threats detected",
          prob,
          prediction !== "phishing"
        );
        showAnalysisButton({
          id: `popup_${Date.now()}`,
          url: activeTabUrl,
          reason: data.reason || localRes.reason,
          probability: prob,
          rawScore: data.raw_score ?? prob,
          prediction,
          features: data.features || localRes.features,
          breakdown: data.breakdown || localRes.breakdown,
          source: "api",
        });
      } catch (_) {}
    });
  }

  chrome.storage.local.get(
    ["settings", "darkMode", "backendOnline", "phishingHistory", "totalBlocked", "trustedDomains", "blockedDomains"],
    (res) => {
      currentSettings = { ...DEFAULT_SETTINGS, ...(res.settings || {}) };
      cachedLists = {
        trustedDomains: Array.isArray(res.trustedDomains) ? res.trustedDomains : [],
        blockedDomains: Array.isArray(res.blockedDomains) ? res.blockedDomains : [],
      };
      applyTheme(res.darkMode);
      if (toggleEl) toggleEl.checked = currentSettings.enabled;
      setStatusIndicator(res.backendOnline);

      const history = Array.isArray(res.phishingHistory) ? res.phishingHistory : [];
      const now = new Date();
      const todayStr = now.toDateString();
      const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
      const total = Math.max(Number(res.totalBlocked) || 0, history.length);
      if (statBlocked) statBlocked.textContent = String(total);
      if (statWeek) statWeek.textContent = String(history.filter((h) => h.time && new Date(h.time) >= weekAgo).length);
      if (statToday) statToday.textContent = String(history.filter((h) => h.time && new Date(h.time).toDateString() === todayStr).length);

      inspectActiveTab();
    }
  );

  themeBtn?.addEventListener("click", () => {
    const next = !document.body.classList.contains("dark");
    applyTheme(next);
    chrome.storage.local.set({ darkMode: next });
  });

  settingsBtn?.addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html#settings") });
    window.close();
  });

  toggleEl?.addEventListener("change", () => {
    currentSettings = { ...currentSettings, enabled: toggleEl.checked };
    chrome.storage.local.set({ settings: currentSettings }, inspectActiveTab);
  });

  quickTrustBtn?.addEventListener("click", () => {
    if (!activeTabHost) return;
    const next = [...new Set([...cachedLists.trustedDomains, activeTabHost])];
    cachedLists.trustedDomains = next;
    chrome.storage.local.set({ trustedDomains: next }, inspectActiveTab);
  });

  testDemoBtn?.addEventListener("click", () => {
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
    testDemoBtn.disabled = true;
    testDemoBtn.textContent = "Opening demo...";
    chrome.storage.local.get({ detectionRecords: {} }, (res) => {
      const records = { ...(res.detectionRecords || {}) };
      records[detId] = record;
      chrome.storage.local.set({ detectionRecords: records, lastDetection: record }, () => {
        chrome.tabs.create(
          { url: `${chrome.runtime.getURL("simple_warning.html")}?id=${encodeURIComponent(detId)}` },
          () => {
            testDemoBtn.disabled = false;
            testDemoBtn.textContent = "Test Protection →";
            window.close();
          }
        );
      });
    });
  });

  async function runManualScan() {
    const raw = (scanInput.value || "").trim();
    if (!raw) return;
    const { url: normalized, error } = normalizeUrl(raw);
    if (error || !normalized) {
      renderScanBox("phishing", "Invalid URL", error || "Enter a valid http:// or https:// URL.");
      return;
    }

    scanBtn.disabled = true;
    const localRes = quickLocalCheck(normalized);
    renderScanBox(
      localRes.isPhishing ? "phishing" : "safe",
      `${localRes.isPhishing ? "Phishing" : "Legitimate"} — ${localRes.probability}% risk`,
      `${localRes.reason}${isShortenerUrl(normalized) ? " (expanding short link...)" : " (verifying...)"}`,
      localRes.breakdown
    );
    showAnalysisButton({
      id: `scan_${Date.now()}`,
      url: normalized,
      reason: localRes.reason,
      probability: localRes.probability,
      rawScore: localRes.rawScore,
      prediction: localRes.prediction,
      features: localRes.features,
      breakdown: localRes.breakdown,
      source: "local",
    });

    try {
      const endpoint = isShortenerUrl(normalized) ? "/expand" : "/predict";
      const data = await callApi(endpoint, { url: normalized });
      const targetUrl = data.final_url || normalized;
      const prediction = (data.prediction || "legitimate").toLowerCase();
      const prob = Number(data.probability) || 0;
      const extra = data.expanded ? `Expanded → ${targetUrl} · ` : "";
      renderScanBox(
        prediction === "phishing" ? "phishing" : "safe",
        `${prediction === "phishing" ? "Phishing" : "Legitimate"} — ${prob}% risk`,
        `${extra}${data.reason || "Analysis complete"}`,
        data.breakdown || localRes.breakdown
      );
      showAnalysisButton({
        id: `scan_${Date.now()}`,
        url: targetUrl,
        originalUrl: data.expanded ? normalized : undefined,
        reason: data.reason || localRes.reason,
        probability: prob,
        rawScore: data.raw_score ?? prob,
        prediction,
        features: data.features || localRes.features,
        breakdown: data.breakdown || localRes.breakdown,
        source: data.expanded ? "expanded" : "api",
      });
    } catch (_) {
      renderScanBox(
        localRes.isPhishing ? "phishing" : "safe",
        `${localRes.isPhishing ? "Phishing" : "Legitimate"} — ${localRes.probability}% risk`,
        `${localRes.reason} (local mode)`,
        localRes.breakdown
      );
    } finally {
      scanBtn.disabled = false;
    }
  }

  scanBtn?.addEventListener("click", runManualScan);
  scanInput?.addEventListener("keydown", (e) => { if (e.key === "Enter") runManualScan(); });

  analysisBtn?.addEventListener("click", () => {
    if (!lastScanRecord) return;
    chrome.storage.local.get({ detectionRecords: {} }, (res) => {
      const records = { ...(res.detectionRecords || {}) };
      records[lastScanRecord.id] = { ...lastScanRecord, savedAt: Date.now() };
      chrome.storage.local.set({ detectionRecords: records, lastDetection: lastScanRecord }, () => {
        chrome.tabs.create({
          url: `${chrome.runtime.getURL("details.html")}?id=${encodeURIComponent(lastScanRecord.id)}`,
        });
        window.close();
      });
    });
  });

  dashBtn?.addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
    window.close();
  });

  reportBtn?.addEventListener("click", () => {
    if (!activeTabUrl || isInternalUrl(activeTabUrl)) return;
    reportBtn.disabled = true;
    reportBtn.textContent = "Reporting...";
    chrome.runtime.sendMessage({ action: "reportSite", url: activeTabUrl }, (resp) => {
      if (resp?.success && resp.backendSaved) reportBtn.textContent = "Reported ✓";
      else if (resp?.success) reportBtn.textContent = "Saved Locally";
      else reportBtn.textContent = "Failed";
      setTimeout(() => {
        reportBtn.textContent = "Report Site";
        reportBtn.disabled = false;
      }, 2200);
    });
  });
});
