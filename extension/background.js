/* ============================================================
 * PhishGuard Background Service Worker (MV3 — v2.0.0)
 * ============================================================ */

importScripts("local_detector.js");

const {
  DEFAULT_BACKEND_URL,
  DEFAULT_SETTINGS,
  isSafeDomain,
  isLoopbackHost,
  isInternalUrl,
  quickLocalCheck,
  getApiBaseUrls,
} = self.PhishGuardDetector;

const NORMAL_ICONS = {
  16: "icons/icon16.png",
  32: "icons/icon32.png",
  48: "icons/icon48.png",
  64: "icons/icon64.png",
  128: "icons/icon128.png",
};

const ALERT_ICONS = {
  16: "icons/icon-alert16.png",
  32: "icons/icon-alert32.png",
  48: "icons/icon-alert48.png",
  128: "icons/icon-alert128.png",
};

const KEEP_ALIVE_ALARM = "phishguard-keep-alive";
const MAX_HISTORY_ITEMS = 500;
const MAX_DETECTION_CACHE = 25;
const CONTENT_BLOCK_THRESHOLD = 65;

// Short-lived in-memory dedup to avoid double-checking the same tab+URL during redirects
const recentChecks = new Map();
const DEDUP_MS = 3000;

// Serialized storage write queues to avoid racing read-modify-write
let historyQueue = Promise.resolve();
let recordQueue = Promise.resolve();

// ── Settings ──────────────────────────────────────────────────
function getSettings() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ settings: DEFAULT_SETTINGS }, (res) => {
      resolve({ ...DEFAULT_SETTINGS, ...(res.settings || {}) });
    });
  });
}

function getTrustedDomains() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ trustedDomains: [] }, (res) => {
      resolve(Array.isArray(res.trustedDomains) ? res.trustedDomains : []);
    });
  });
}

function isHostTrusted(rawUrl, trustedDomains) {
  try {
    const hostname = new URL(rawUrl).hostname.toLowerCase();
    return trustedDomains.some((d) => {
      const clean = String(d || "").toLowerCase().trim();
      return clean && (hostname === clean || hostname.endsWith("." + clean));
    });
  } catch (_) {
    return false;
  }
}

// ── Keep-alive alarm (replaces MV3-unreliable setInterval) ────
async function pingBackend() {
  try {
    const settings = await getSettings();
    const base = (settings.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, "");
    const res = await fetch(`${base}/health`, {
      method: "GET",
      signal: AbortSignal.timeout(10000),
    });
    chrome.storage.local.set({ backendOnline: res.ok });
  } catch (_) {
    chrome.storage.local.set({ backendOnline: false });
  }
}

function ensureAlarm() {
  chrome.alarms.get(KEEP_ALIVE_ALARM, (existing) => {
    if (!existing) {
      chrome.alarms.create(KEEP_ALIVE_ALARM, { periodInMinutes: 14 });
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  ensureAlarm();
  chrome.storage.local.get(["settings"], (res) => {
    if (!res.settings) chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
  });
  pingBackend();
});

chrome.runtime.onStartup.addListener(() => {
  ensureAlarm();
  pingBackend();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEP_ALIVE_ALARM) pingBackend();
});

// Initialize immediately on worker wake
ensureAlarm();

// ── Safe badge/icon helpers ───────────────────────────────────
function setPhishingBadge(tabId) {
  if (!tabId || tabId < 0) return;
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab) return;
    chrome.action.setIcon({ tabId, path: ALERT_ICONS }).catch(() => {});
    chrome.action.setBadgeText({ tabId, text: "!" }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#c62828" }).catch(() => {});
  });
}

function clearBadge(tabId) {
  if (!tabId || tabId < 0) return;
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab) return;
    chrome.action.setIcon({ tabId, path: NORMAL_ICONS }).catch(() => {});
    chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
  });
}

// ── Notifications ─────────────────────────────────────────────
async function showPhishingNotification(url, reason) {
  const settings = await getSettings();
  if (!settings.notificationsEnabled) return;
  try {
    let displayHost = url;
    try { displayHost = new URL(url).hostname; } catch (_) {}
    chrome.notifications.create(`phishguard_block_${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon-alert48.png",
      title: "PhishGuard Blocked a Threat",
      message: `${displayHost} — ${(reason || "Phishing site detected").slice(0, 120)}`,
      priority: 2,
    });
  } catch (_) {}
}

// ── Per-tab detection record management ───────────────────────
function makeDetectionId() {
  return `det_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
}

function saveDetectionRecord(id, record) {
  recordQueue = recordQueue.then(
    () =>
      new Promise((resolve) => {
        chrome.storage.local.get({ detectionRecords: {} }, (res) => {
          const records = res.detectionRecords && typeof res.detectionRecords === "object"
            ? { ...res.detectionRecords }
            : {};
          records[id] = { ...record, id, savedAt: Date.now() };

          // Prune oldest records past limit
          const entries = Object.entries(records).sort(
            (a, b) => (b[1].savedAt || 0) - (a[1].savedAt || 0)
          );
          const pruned = Object.fromEntries(entries.slice(0, MAX_DETECTION_CACHE));

          chrome.storage.local.set({ detectionRecords: pruned, lastDetection: records[id] }, resolve);
        });
      })
  ).catch(() => {});
  return recordQueue;
}

function updateDetectionRecord(id, patch) {
  recordQueue = recordQueue.then(
    () =>
      new Promise((resolve) => {
        chrome.storage.local.get({ detectionRecords: {}, lastDetection: null }, (res) => {
          const records = res.detectionRecords && typeof res.detectionRecords === "object"
            ? { ...res.detectionRecords }
            : {};
          if (!records[id]) {
            resolve();
            return;
          }
          records[id] = { ...records[id], ...patch };
          const update = { detectionRecords: records };
          if (res.lastDetection && res.lastDetection.id === id) {
            update.lastDetection = records[id];
          }
          chrome.storage.local.set(update, resolve);
        });
      })
  ).catch(() => {});
  return recordQueue;
}

function clampPct(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(100, Math.round(v)));
}

function logPhishingDetection(record) {
  historyQueue = historyQueue.then(
    () =>
      new Promise((resolve) => {
        chrome.storage.local.get({ phishingHistory: [], totalBlocked: 0 }, (data) => {
          const history = Array.isArray(data.phishingHistory) ? data.phishingHistory : [];
          const prob = clampPct(record.probability);
          history.push({
            id: record.id,
            url: record.url,
            reason: record.reason,
            probability: prob,
            riskScore: prob,
            prediction: "phishing",
            features: record.features || {},
            time: new Date().toISOString(),
          });
          while (history.length > MAX_HISTORY_ITEMS) history.shift();
          chrome.storage.local.set(
            {
              phishingHistory: history,
              totalBlocked: (Number(data.totalBlocked) || 0) + 1,
            },
            resolve
          );
        });
      })
  ).catch(() => {});
  return historyQueue;
}

function updateHistoryEntryFeatures(id, reason, probability, features) {
  historyQueue = historyQueue.then(
    () =>
      new Promise((resolve) => {
        chrome.storage.local.get({ phishingHistory: [] }, (data) => {
          const history = Array.isArray(data.phishingHistory) ? data.phishingHistory : [];
          const idx = history.findIndex((h) => h.id === id);
          if (idx === -1) {
            resolve();
            return;
          }
          const prob = clampPct(probability);
          history[idx] = {
            ...history[idx],
            reason,
            probability: prob,
            riskScore: prob,
            features,
          };
          chrome.storage.local.set({ phishingHistory: history }, resolve);
        });
      })
  ).catch(() => {});
  return historyQueue;
}

function incrementScanned() {
  chrome.storage.local.get({ totalScanned: 0 }, (r) => {
    chrome.storage.local.set({ totalScanned: (Number(r.totalScanned) || 0) + 1 });
  });
}

// ── Per-tab content signals (session storage preferred) ───────
const sessionStore = chrome.storage.session || chrome.storage.local;

function saveTabContentSignals(tabId, url, signals, riskScore) {
  if (!tabId || tabId < 0) return;
  const key = `contentSignals_${tabId}`;
  sessionStore.set({
    [key]: { url, signals, riskScore, time: Date.now() },
  });
}

function clearTabContentSignals(tabId) {
  if (!tabId || tabId < 0) return;
  sessionStore.remove(`contentSignals_${tabId}`);
}

chrome.tabs.onRemoved.addListener((tabId) => {
  recentChecks.delete(tabId);
  clearTabContentSignals(tabId);
});

// ── Network helper with fallback ──────────────────────────────
async function fetchJsonWithFallback(baseUrls, path, body, timeoutMs = 8000) {
  for (const base of baseUrls) {
    try {
      const res = await fetch(`${base}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        chrome.storage.local.set({ backendOnline: true });
        return await res.json();
      }
    } catch (_) {
      // Try next backend endpoint
    }
  }
  chrome.storage.local.set({ backendOnline: false });
  throw new Error("All API endpoints unreachable");
}

function redirectToWarning(tabId, detId) {
  const warningUrl = `${chrome.runtime.getURL("simple_warning.html")}?id=${encodeURIComponent(detId)}`;
  chrome.tabs.update(tabId, { url: warningUrl }).catch(() => {});
}

// ── Core tab URL detection pipeline ───────────────────────────
async function checkTabUrl(tabId, tabUrl) {
  if (isInternalUrl(tabUrl)) return;

  let hostname = "";
  try {
    hostname = new URL(tabUrl).hostname.toLowerCase();
  } catch (_) {
    return;
  }

  // Skip local dev hosts
  if (isLoopbackHost(hostname)) {
    clearBadge(tabId);
    return;
  }

  const [settings, trustedDomains] = await Promise.all([getSettings(), getTrustedDomains()]);
  if (!settings.enabled) {
    clearBadge(tabId);
    return;
  }

  // Skip built-in safe list & user-trusted list
  if (isSafeDomain(hostname) || isHostTrusted(tabUrl, trustedDomains)) {
    clearBadge(tabId);
    return;
  }

  // Dedup duplicate loading/url events for the exact same tab + URL within DEDUP_MS
  const prev = recentChecks.get(tabId);
  const now = Date.now();
  if (prev && prev.url === tabUrl && now - prev.ts < DEDUP_MS) return;
  recentChecks.set(tabId, { url: tabUrl, ts: now });

  // Clear old content signals on navigation
  clearTabContentSignals(tabId);

  const baseUrls = getApiBaseUrls(settings.backendUrl);

  // ── Layer 1: Instant local heuristic check ──────────────────
  const localResult = quickLocalCheck(tabUrl);
  if (localResult.isPhishing) {
    const detId = makeDetectionId();
    const record = {
      id: detId,
      url: tabUrl,
      reason: localResult.reason,
      probability: localResult.probability,
      prediction: "phishing",
      features: localResult.features || {},
      source: "local",
    };

    await saveDetectionRecord(detId, record);
    redirectToWarning(tabId, detId);
    setPhishingBadge(tabId);
    showPhishingNotification(tabUrl, localResult.reason);
    logPhishingDetection(record);

    // Enrich this exact detection record (never overwriting newer tabs)
    fetchJsonWithFallback(baseUrls, "/predict", { url: tabUrl })
      .then((data) => {
        if (!data?.features || typeof data.features !== "object") return;
        const enrichedReason = data.reason || localResult.reason;
        const enrichedProb = Math.max(clampPct(data.probability), clampPct(localResult.probability));
        const enrichedFeatures = {
          ...localResult.features,
          ...data.features,
          "Risk Score": `${enrichedProb}/100`,
          "Verdict": "PHISHING",
        };
        updateDetectionRecord(detId, {
          reason: enrichedReason,
          probability: enrichedProb,
          features: enrichedFeatures,
          source: "local+api",
        });
        updateHistoryEntryFeatures(detId, enrichedReason, enrichedProb, enrichedFeatures);
      })
      .catch(() => {});
    return;
  }

  // ── Layer 2: Backend API check (domain age + full engine) ───
  try {
    const data = await fetchJsonWithFallback(baseUrls, "/predict", { url: tabUrl });
    const prediction = (data?.prediction || "").toLowerCase();
    if (prediction === "phishing") {
      // Re-check trust in case user trusted while request was in flight
      const freshTrusted = await getTrustedDomains();
      if (isHostTrusted(tabUrl, freshTrusted)) {
        clearBadge(tabId);
        return;
      }
      const detId = makeDetectionId();
      const record = {
        id: detId,
        url: tabUrl,
        reason: data.reason || "Suspicious patterns detected",
        probability: clampPct(data.probability),
        prediction: "phishing",
        features: data.features && typeof data.features === "object" ? data.features : {},
        source: "api",
      };
      await saveDetectionRecord(detId, record);
      redirectToWarning(tabId, detId);
      setPhishingBadge(tabId);
      showPhishingNotification(tabUrl, record.reason);
      logPhishingDetection(record);
    } else {
      incrementScanned();
      clearBadge(tabId);
    }
  } catch (_) {
    // Backend offline — local check already cleared this URL
    incrementScanned();
    clearBadge(tabId);
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (changeInfo.status === "loading" ? tab?.url : null);
  if (!url) return;
  if (isInternalUrl(url)) return;
  checkTabUrl(tabId, url);
});

// ── Runtime Message Handlers ──────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return;

  if (message.action === "closeTab" && sender.tab?.id) {
    chrome.tabs.remove(sender.tab.id).catch(() => {});
    return;
  }

  if (message.action === "openDetails") {
    const idParam = message.id ? `?id=${encodeURIComponent(message.id)}` : "";
    const detailsUrl = chrome.runtime.getURL(`details.html${idParam}`);
    if (sender.tab?.id) {
      chrome.tabs.update(sender.tab.id, { url: detailsUrl }).catch(() => {});
    } else {
      chrome.tabs.create({ url: detailsUrl }).catch(() => {});
    }
    return;
  }

  if (message.action === "openDashboard") {
    const dashboardUrl = chrome.runtime.getURL("dashboard.html");
    chrome.tabs.create({ url: dashboardUrl }).catch(() => {});
    return;
  }

  if (message.action === "pingBackend") {
    pingBackend().then(() => {
      chrome.storage.local.get(["backendOnline"], (r) => {
        sendResponse({ online: r.backendOnline === true });
      });
    });
    return true;
  }

  // ── Layer 3: Content Script Signals ─────────────────────────
  if (message.action === "contentSignals" && message.url && sender.tab?.id) {
    (async () => {
      const tabId = sender.tab.id;
      const pageUrl = message.url;
      const signals = message.signals && typeof message.signals === "object" ? message.signals : {};
      const contentRisk = Number(message.riskScore) || 0;

      if (isInternalUrl(pageUrl)) return;
      saveTabContentSignals(tabId, pageUrl, signals, contentRisk);

      const [settings, trustedDomains] = await Promise.all([getSettings(), getTrustedDomains()]);
      if (!settings.enabled || !settings.contentAnalysisEnabled) return;
      if (isSafeDomain(pageUrl) || isHostTrusted(pageUrl, trustedDomains)) return;

      let hostname = "";
      try { hostname = new URL(pageUrl).hostname.toLowerCase(); } catch (_) { return; }
      if (isLoopbackHost(hostname)) return;

      // Only actively block from content signals on severe credential-theft combinations
      const severeCombo =
        Boolean(signals.formActionMismatch) &&
        (Boolean(signals.hasPasswordField) || Boolean(signals.titleSpoofing));

      if (severeCombo && contentRisk >= CONTENT_BLOCK_THRESHOLD) {
        const localRes = quickLocalCheck(pageUrl);
        const mergedFeatures = { ...(localRes.features || {}) };
        if (signals.hasPasswordField) mergedFeatures["Password Field"] = "Yes";
        if (signals.formActionMismatch) mergedFeatures["Form Action Mismatch"] = String(signals.formActionMismatch);
        if (signals.hiddenIframes) mergedFeatures["Hidden Iframes"] = String(signals.hiddenIframes);
        if (signals.suspiciousScripts) mergedFeatures["Suspicious Scripts"] = String(signals.suspiciousScripts);
        if (signals.titleSpoofing) mergedFeatures["Title Spoofing"] = String(signals.titleSpoofing);

        const combinedProb = clampPct(Math.max(localRes.probability, contentRisk));
        mergedFeatures["Risk Score"] = `${combinedProb}/100`;
        mergedFeatures["Verdict"] = "PHISHING";

        const reasons = [];
        if (signals.formActionMismatch) reasons.push(`Form submits credentials to ${signals.formActionMismatch}`);
        if (signals.titleSpoofing) reasons.push(`Page title spoofs '${signals.titleSpoofing}'`);
        if (signals.suspiciousScripts) reasons.push(`${signals.suspiciousScripts} script(s) from suspicious TLD`);
        const reason = reasons.join("; ") || "Suspicious page content detected";

        const detId = makeDetectionId();
        const record = {
          id: detId,
          url: pageUrl,
          reason,
          probability: combinedProb,
          prediction: "phishing",
          features: mergedFeatures,
          source: "content",
        };
        await saveDetectionRecord(detId, record);
        redirectToWarning(tabId, detId);
        setPhishingBadge(tabId);
        showPhishingNotification(pageUrl, reason);
        logPhishingDetection(record);
      }
    })();
    return;
  }

  // ── Report Site Handler ─────────────────────────────────────
  if (message.action === "reportSite" && message.url) {
    (async () => {
      const url = String(message.url).trim();
      if (isInternalUrl(url)) {
        sendResponse({ success: false, error: "Only http/https websites can be reported." });
        return;
      }

      // Always store locally first
      await new Promise((resolve) => {
        chrome.storage.local.get({ reportedSites: [] }, (data) => {
          const reports = Array.isArray(data.reportedSites) ? data.reportedSites : [];
          if (!reports.some((r) => r.url === url)) {
            reports.push({ url, time: new Date().toISOString(), status: "Pending" });
          }
          chrome.storage.local.set({ reportedSites: reports.slice(-200) }, resolve);
        });
      });

      const settings = await getSettings();
      const baseUrls = getApiBaseUrls(settings.backendUrl);
      try {
        const data = await fetchJsonWithFallback(baseUrls, "/report", {
          url,
          reason: message.reason || "User reported phishing",
        });
        // Mark synced
        chrome.storage.local.get({ reportedSites: [] }, (res) => {
          const reports = (res.reportedSites || []).map((r) =>
            r.url === url ? { ...r, status: "Synced" } : r
          );
          chrome.storage.local.set({ reportedSites: reports });
        });
        sendResponse({ success: true, backendSaved: true, data });
      } catch (err) {
        sendResponse({ success: true, backendSaved: false, error: err.message });
      }
    })();
    return true;
  }
});
