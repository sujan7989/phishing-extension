/* ============================================================
 * PhishGuard Background Service Worker (MV3 — v2.5.0)
 * Layers:
 *   0 — Personal blocklist & trusted allowlist
 *   1 — Instant local URL heuristic + score breakdown
 *   2 — Backend API (RDAP domain age + Threat Feed + Shortener expander)
 *   3 — Content script (credential theft + anchor-text spoofing)
 * Extras:
 *   - webNavigation.onBeforeNavigate fast interception
 *   - Right-click context menu "Scan link with PhishGuard"
 *   - Clickable notifications opening full Security Analysis Report
 *   - Serialized storage queues (zero simultaneous-tab race conditions)
 * ============================================================ */

importScripts("local_detector.js");

const {
  DEFAULT_BACKEND_URL,
  DEFAULT_SETTINGS,
  isSafeDomain,
  isShortenerUrl,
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
const CONTEXT_SCAN_MENU_ID = "phishguard-scan-link";
const MAX_HISTORY_ITEMS = 500;
const MAX_DETECTION_CACHE = 40;
const CONTENT_BLOCK_THRESHOLD = 65;

const recentChecks = new Map();
const DEDUP_MS = 3000;
const notifToDetId = new Map();

let historyQueue = Promise.resolve();
let recordQueue = Promise.resolve();

// ── Storage helpers ───────────────────────────────────────────
function getSettings() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ settings: DEFAULT_SETTINGS }, (res) => {
      resolve({ ...DEFAULT_SETTINGS, ...(res.settings || {}) });
    });
  });
}

function getDomainLists() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ trustedDomains: [], blockedDomains: [] }, (res) => {
      resolve({
        trustedDomains: Array.isArray(res.trustedDomains) ? res.trustedDomains : [],
        blockedDomains: Array.isArray(res.blockedDomains) ? res.blockedDomains : [],
      });
    });
  });
}

function matchesDomainList(rawUrl, list) {
  try {
    const hostname = new URL(rawUrl).hostname.toLowerCase();
    return list.some((d) => {
      const clean = String(d || "").toLowerCase().trim();
      return clean && (hostname === clean || hostname.endsWith("." + clean));
    });
  } catch (_) {
    return false;
  }
}

// ── Keep-alive alarm & context menu ───────────────────────────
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
  chrome.alarms?.get(KEEP_ALIVE_ALARM, (existing) => {
    if (!existing) chrome.alarms.create(KEEP_ALIVE_ALARM, { periodInMinutes: 14 });
  });
}

function ensureContextMenu() {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_SCAN_MENU_ID,
      title: "Scan link with PhishGuard",
      contexts: ["link"],
    });
  });
}

chrome.runtime.onInstalled.addListener(() => {
  ensureAlarm();
  ensureContextMenu();
  chrome.storage.local.get(["settings"], (res) => {
    if (!res.settings) {
      chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
    } else {
      chrome.storage.local.set({ settings: { ...DEFAULT_SETTINGS, ...res.settings } });
    }
  });
  pingBackend();
});

chrome.runtime.onStartup.addListener(() => {
  ensureAlarm();
  ensureContextMenu();
  pingBackend();
});

chrome.alarms?.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEP_ALIVE_ALARM) pingBackend();
});

ensureAlarm();

// ── Badge, icon & live toolbar tooltip ────────────────────────
function setTabActionState(tabId, { alert = false, badgeText = "", title = "PhishGuard — Protected" }) {
  if (!tabId || tabId < 0) return;
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab) return;
    chrome.action.setIcon({ tabId, path: alert ? ALERT_ICONS : NORMAL_ICONS }).catch(() => {});
    chrome.action.setBadgeText({ tabId, text: badgeText }).catch(() => {});
    if (alert) {
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#c62828" }).catch(() => {});
    }
    chrome.action.setTitle({ tabId, title }).catch(() => {});
  });
}

function setPhishingBadge(tabId, prob = 100) {
  setTabActionState(tabId, {
    alert: true,
    badgeText: "!",
    title: `PhishGuard — BLOCKED (${clampPct(prob)}% risk)`,
  });
}

function clearBadge(tabId, title = "PhishGuard — Safe") {
  setTabActionState(tabId, { alert: false, badgeText: "", title });
}

// ── Clickable OS notifications ────────────────────────────────
async function showNotification({ title, message, alert = true, detId = null }) {
  const settings = await getSettings();
  if (!settings.notificationsEnabled) return;
  try {
    const id = `phishguard_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    if (detId) {
      notifToDetId.set(id, detId);
      if (notifToDetId.size > 30) {
        const firstKey = notifToDetId.keys().next().value;
        notifToDetId.delete(firstKey);
      }
    }
    chrome.notifications.create(id, {
      type: "basic",
      iconUrl: alert ? "icons/icon-alert48.png" : "icons/icon48.png",
      title,
      message: String(message || "").slice(0, 160),
      priority: alert ? 2 : 1,
    });
  } catch (_) {}
}

chrome.notifications?.onClicked.addListener((notifId) => {
  const detId = notifToDetId.get(notifId);
  if (!detId) return;
  notifToDetId.delete(notifId);
  chrome.notifications.clear(notifId);
  chrome.tabs.create({
    url: `${chrome.runtime.getURL("details.html")}?id=${encodeURIComponent(detId)}`,
  }).catch(() => {});
});

// ── Serialized storage queues ─────────────────────────────────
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
            source: record.source || "local",
            features: record.features || {},
            breakdown: Array.isArray(record.breakdown) ? record.breakdown : [],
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

function updateHistoryEntry(id, patch) {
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
          history[idx] = { ...history[idx], ...patch };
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

// ── Per-tab content signals ───────────────────────────────────
const sessionStore = chrome.storage.session || chrome.storage.local;

function saveTabContentSignals(tabId, url, signals, riskScore) {
  if (!tabId || tabId < 0) return;
  sessionStore.set({
    [`contentSignals_${tabId}`]: { url, signals, riskScore, time: Date.now() },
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

// ── Backend network helper ────────────────────────────────────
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
    } catch (_) {}
  }
  chrome.storage.local.set({ backendOnline: false });
  throw new Error("All API endpoints unreachable");
}

function redirectToWarning(tabId, detId) {
  const warningUrl = `${chrome.runtime.getURL("simple_warning.html")}?id=${encodeURIComponent(detId)}`;
  chrome.tabs.update(tabId, { url: warningUrl }).catch(() => {});
}

// ── Built-in Safe Demo Flow ───────────────────────────────────
async function runDemoWarning(senderTabId = null) {
  const demoUrl = "http://paypal-verify-demo.fake/login";
  const localRes = quickLocalCheck(demoUrl);
  const detId = makeDetectionId();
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
  };
  await saveDetectionRecord(detId, record);
  const warningUrl = `${chrome.runtime.getURL("simple_warning.html")}?id=${encodeURIComponent(detId)}`;
  if (senderTabId) {
    chrome.tabs.update(senderTabId, { url: warningUrl }).catch(() => {});
  } else {
    chrome.tabs.create({ url: warningUrl }).catch(() => {});
  }
}

// ── Right-click Context Menu Scan ─────────────────────────────
chrome.contextMenus?.onClicked.addListener(async (info) => {
  if (info.menuItemId !== CONTEXT_SCAN_MENU_ID || !info.linkUrl) return;
  const linkUrl = info.linkUrl;
  if (isInternalUrl(linkUrl)) return;

  const [settings, lists] = await Promise.all([getSettings(), getDomainLists()]);
  const baseUrls = getApiBaseUrls(settings.backendUrl);
  const localRes = quickLocalCheck(linkUrl);

  let record = {
    id: makeDetectionId(),
    url: linkUrl,
    reason: localRes.reason,
    probability: localRes.probability,
    rawScore: localRes.rawScore,
    prediction: localRes.prediction,
    features: localRes.features,
    breakdown: localRes.breakdown,
    source: "context-menu",
  };

  if (matchesDomainList(linkUrl, lists.blockedDomains)) {
    record.prediction = "phishing";
    record.probability = 100;
    record.reason = "Blocked by your personal blocklist";
    record.breakdown = [{ signal: "Personal Blocklist", detail: "Domain is on your blocklist", points: 100, severity: "high" }];
    record.features = { ...record.features, "Risk Score": "100/100", "Verdict": "PHISHING" };
    record.source = "blocklist";
  } else {
    const endpoint = isShortenerUrl(linkUrl) ? "/expand" : "/predict";
    try {
      const data = await fetchJsonWithFallback(baseUrls, endpoint, { url: linkUrl });
      const targetUrl = data.final_url || linkUrl;
      record = {
        ...record,
        url: targetUrl,
        originalUrl: data.expanded ? linkUrl : undefined,
        reason: data.reason || record.reason,
        probability: clampPct(data.probability),
        rawScore: data.raw_score ?? data.probability,
        prediction: (data.prediction || record.prediction).toLowerCase(),
        features: data.features || record.features,
        breakdown: Array.isArray(data.breakdown) ? data.breakdown : record.breakdown,
        source: data.expanded ? "expanded" : "api",
      };
    } catch (_) {}
  }

  await saveDetectionRecord(record.id, record);
  let host = record.url;
  try { host = new URL(record.url).hostname; } catch (_) {}
  const isPhish = record.prediction === "phishing";
  showNotification({
    title: isPhish ? `PhishGuard: Phishing Link (${record.probability}%)` : `PhishGuard: Link Looks Safe (${record.probability}%)`,
    message: `${host} — ${record.reason}. Click for full report.`,
    alert: isPhish,
    detId: record.id,
  });
});

// ── Core tab URL detection pipeline ───────────────────────────
async function checkTabUrl(tabId, tabUrl) {
  if (isInternalUrl(tabUrl)) return;
  let hostname = "";
  try { hostname = new URL(tabUrl).hostname.toLowerCase(); } catch (_) { return; }

  if (isLoopbackHost(hostname)) {
    clearBadge(tabId, `PhishGuard — Local Dev (${hostname})`);
    return;
  }

  const [settings, lists] = await Promise.all([getSettings(), getDomainLists()]);
  if (!settings.enabled) {
    clearBadge(tabId, "PhishGuard — Protection Paused");
    return;
  }

  // Allowlist takes priority over heuristic scanning
  if (matchesDomainList(tabUrl, lists.trustedDomains)) {
    clearBadge(tabId, `PhishGuard — Trusted (${hostname})`);
    return;
  }

  // Dedup rapid duplicate webNavigation + tabs.onUpdated events
  const prev = recentChecks.get(tabId);
  const now = Date.now();
  if (prev && prev.url === tabUrl && now - prev.ts < DEDUP_MS) return;
  recentChecks.set(tabId, { url: tabUrl, ts: now });

  clearTabContentSignals(tabId);

  // ── Layer 0: Personal Blocklist ─────────────────────────────
  if (matchesDomainList(tabUrl, lists.blockedDomains)) {
    const detId = makeDetectionId();
    const baseLocal = quickLocalCheck(tabUrl);
    const record = {
      id: detId,
      url: tabUrl,
      reason: `Blocked by your personal blocklist (${hostname})`,
      probability: 100,
      rawScore: 100,
      prediction: "phishing",
      features: { ...baseLocal.features, "Personal Blocklist": "Yes", "Risk Score": "100/100", "Verdict": "PHISHING" },
      breakdown: [{ signal: "Personal Blocklist", detail: `Matched custom blocked domain (${hostname})`, points: 100, severity: "high" }],
      source: "blocklist",
    };
    await saveDetectionRecord(detId, record);
    redirectToWarning(tabId, detId);
    setPhishingBadge(tabId, 100);
    showNotification({ title: "PhishGuard Blocked a Site", message: `${hostname} is on your personal blocklist.`, alert: true, detId });
    logPhishingDetection(record);
    return;
  }

  // Built-in safe list
  if (isSafeDomain(hostname)) {
    clearBadge(tabId, `PhishGuard — Verified Safe (${hostname})`);
    return;
  }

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
      rawScore: localResult.rawScore,
      prediction: "phishing",
      features: localResult.features || {},
      breakdown: localResult.breakdown || [],
      source: "local",
    };

    await saveDetectionRecord(detId, record);
    redirectToWarning(tabId, detId);
    setPhishingBadge(tabId, localResult.probability);
    showNotification({
      title: "PhishGuard Blocked a Threat",
      message: `${hostname} — ${localResult.reason}`,
      alert: true,
      detId,
    });
    logPhishingDetection(record);

    // Background API enrichment (domain age + threat feed)
    fetchJsonWithFallback(baseUrls, "/predict", { url: tabUrl })
      .then((data) => {
        if (!data?.features || typeof data.features !== "object") return;
        const enrichedProb = Math.max(clampPct(data.probability), clampPct(localResult.probability));
        const enrichedBreakdown = Array.isArray(data.breakdown) && data.breakdown.length
          ? data.breakdown
          : localResult.breakdown;
        const enrichedFeatures = {
          ...localResult.features,
          ...data.features,
          "Risk Score": `${enrichedProb}/100`,
          "Verdict": "PHISHING",
        };
        const enrichedReason = data.reason || localResult.reason;
        const source = data.features["Threat Feed Match"]?.startsWith("Yes")
          ? "feed"
          : (data.features["Domain Age"] && data.features["Domain Age"].includes("NEW") ? "domain-age" : "local+api");

        updateDetectionRecord(detId, {
          reason: enrichedReason,
          probability: enrichedProb,
          rawScore: data.raw_score ?? enrichedProb,
          features: enrichedFeatures,
          breakdown: enrichedBreakdown,
          source,
        });
        updateHistoryEntry(detId, {
          reason: enrichedReason,
          probability: enrichedProb,
          riskScore: enrichedProb,
          features: enrichedFeatures,
          breakdown: enrichedBreakdown,
          source,
        });
      })
      .catch(() => {});
    return;
  }

  // ── Layer 2: Backend API check (domain age + threat feed) ───
  try {
    const data = await fetchJsonWithFallback(baseUrls, "/predict", { url: tabUrl });
    const prediction = (data?.prediction || "").toLowerCase();
    const prob = clampPct(data.probability);
    if (prediction === "phishing") {
      const freshLists = await getDomainLists();
      if (matchesDomainList(tabUrl, freshLists.trustedDomains)) {
        clearBadge(tabId, `PhishGuard — Trusted (${hostname})`);
        return;
      }
      const detId = makeDetectionId();
      const features = data.features && typeof data.features === "object" ? data.features : {};
      const source = features["Threat Feed Match"]?.startsWith("Yes")
        ? "feed"
        : (features["Domain Age"] && features["Domain Age"].includes("NEW") ? "domain-age" : "api");
      const record = {
        id: detId,
        url: tabUrl,
        reason: data.reason || "Suspicious patterns detected",
        probability: prob,
        rawScore: data.raw_score ?? prob,
        prediction: "phishing",
        features,
        breakdown: Array.isArray(data.breakdown) ? data.breakdown : [],
        source,
      };
      await saveDetectionRecord(detId, record);
      redirectToWarning(tabId, detId);
      setPhishingBadge(tabId, prob);
      showNotification({
        title: "PhishGuard Blocked a Threat",
        message: `${hostname} — ${record.reason}`,
        alert: true,
        detId,
      });
      logPhishingDetection(record);
    } else {
      incrementScanned();
      clearBadge(
        tabId,
        prob >= 30
          ? `PhishGuard — Caution (${prob}% risk)`
          : `PhishGuard — Safe (${prob}% risk)`
      );
    }
  } catch (_) {
    incrementScanned();
    clearBadge(tabId, `PhishGuard — Safe (Local Mode, ${localResult.probability}%)`);
  }
}

// Fast top-level interception before document commits
chrome.webNavigation?.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || !details.url) return;
  if (isInternalUrl(details.url)) return;
  checkTabUrl(details.tabId, details.url);
});

// Fallback for SPA pushState / redirects
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (changeInfo.status === "loading" ? tab?.url : null);
  if (!url || isInternalUrl(url)) return;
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
    if (sender.tab?.id) chrome.tabs.update(sender.tab.id, { url: detailsUrl }).catch(() => {});
    else chrome.tabs.create({ url: detailsUrl }).catch(() => {});
    return;
  }

  if (message.action === "openDashboard") {
    const hash = message.hash ? `#${String(message.hash).replace(/^#/, "")}` : "";
    chrome.tabs.create({ url: chrome.runtime.getURL(`dashboard.html${hash}`) }).catch(() => {});
    return;
  }

  if (message.action === "runDemo") {
    runDemoWarning(sender.tab?.id || null).then(() => sendResponse({ ok: true }));
    return true;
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

      const [settings, lists] = await Promise.all([getSettings(), getDomainLists()]);
      if (!settings.enabled || !settings.contentAnalysisEnabled) return;
      if (isSafeDomain(pageUrl) || matchesDomainList(pageUrl, lists.trustedDomains)) return;

      let hostname = "";
      try { hostname = new URL(pageUrl).hostname.toLowerCase(); } catch (_) { return; }
      if (isLoopbackHost(hostname)) return;

      const severeCombo =
        Boolean(signals.formActionMismatch) &&
        (Boolean(signals.hasPasswordField) || Boolean(signals.titleSpoofing));

      if (severeCombo && contentRisk >= CONTENT_BLOCK_THRESHOLD) {
        const localRes = quickLocalCheck(pageUrl);
        const mergedFeatures = { ...(localRes.features || {}) };
        const mergedBreakdown = [...(localRes.breakdown || [])];
        const reasons = [];

        if (signals.hasPasswordField) mergedFeatures["Password Field"] = "Yes";
        if (signals.formActionMismatch) {
          mergedFeatures["Form Action Mismatch"] = String(signals.formActionMismatch);
          reasons.push(`Form submits credentials to ${signals.formActionMismatch}`);
          mergedBreakdown.push({
            signal: "Form Action Mismatch",
            detail: `Form submits credentials to ${signals.formActionMismatch}`,
            points: 45,
            severity: "high",
          });
        }
        if (signals.titleSpoofing) {
          mergedFeatures["Title Spoofing"] = String(signals.titleSpoofing);
          reasons.push(`Page title spoofs '${signals.titleSpoofing}'`);
          mergedBreakdown.push({
            signal: "Title Spoofing",
            detail: `Page title spoofs '${signals.titleSpoofing}'`,
            points: 30,
            severity: "high",
          });
        }
        if (signals.hiddenIframes) mergedFeatures["Hidden Iframes"] = String(signals.hiddenIframes);
        if (signals.suspiciousScripts) {
          mergedFeatures["Suspicious Scripts"] = String(signals.suspiciousScripts);
          reasons.push(`${signals.suspiciousScripts} script(s) from suspicious TLD`);
          mergedBreakdown.push({
            signal: "Suspicious Scripts",
            detail: `${signals.suspiciousScripts} script(s) from suspicious TLD`,
            points: 15,
            severity: "medium",
          });
        }
        if (signals.anchorMismatches) {
          mergedFeatures["Spoofed Links"] = String(signals.anchorMismatches);
          mergedBreakdown.push({
            signal: "Spoofed Links",
            detail: `${signals.anchorMismatches} link(s) display a mismatched domain`,
            points: 20,
            severity: "medium",
          });
        }

        mergedBreakdown.sort((a, b) => b.points - a.points);
        const combinedProb = clampPct(Math.max(localRes.probability, contentRisk));
        mergedFeatures["Risk Score"] = `${combinedProb}/100`;
        mergedFeatures["Verdict"] = "PHISHING";
        const reason = reasons.join("; ") || "Suspicious page content detected";

        const detId = makeDetectionId();
        const record = {
          id: detId,
          url: pageUrl,
          reason,
          probability: combinedProb,
          rawScore: combinedProb,
          prediction: "phishing",
          features: mergedFeatures,
          breakdown: mergedBreakdown,
          source: "content",
        };
        await saveDetectionRecord(detId, record);
        redirectToWarning(tabId, detId);
        setPhishingBadge(tabId, combinedProb);
        showNotification({ title: "PhishGuard Blocked Credential Theft", message: `${hostname} — ${reason}`, alert: true, detId });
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
