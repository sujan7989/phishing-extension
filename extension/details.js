document.addEventListener("DOMContentLoaded", () => {
  const { DEFAULT_SETTINGS, PHISHING_THRESHOLD, getApiBaseUrls } = window.PhishGuardDetector;
  const params = new URLSearchParams(window.location.search);
  const detId = params.get("id") || "";

  const themeBtn = document.getElementById("themeBtn");
  const toastEl = document.getElementById("toast");

  let currentRecord = null;
  let currentSettings = { ...DEFAULT_SETTINGS };

  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add("show");
    setTimeout(() => toastEl.classList.remove("show"), 2200);
  }

  function applyTheme(dark) {
    document.body.classList.toggle("dark", Boolean(dark));
    if (themeBtn) themeBtn.textContent = dark ? "Light" : "Dark";
  }

  function getBadgeInfo(key, valStr) {
    const keyLower = key.toLowerCase();
    const valLower = valStr.toLowerCase();
    if (keyLower.includes("https")) {
      return valLower === "yes"
        ? { cls: "badge-no", rank: 2 }
        : { cls: "badge-yes", rank: 0 };
    }
    if (keyLower.includes("domain age")) {
      if (valLower.includes("new")) return { cls: "badge-yes", rank: 0 };
      if (valLower.includes("recent")) return { cls: "badge-warn", rank: 1 };
      return { cls: "", rank: 3 };
    }
    if (valLower === "phishing") return { cls: "badge-yes", rank: 0 };
    if (valLower === "legitimate" || valLower === "none" || valLower === "0") return { cls: "badge-no", rank: 3 };
    if (valLower === "yes" || valLower.startsWith("yes (")) return { cls: "badge-yes", rank: 0 };
    if (valLower === "no") return { cls: "badge-no", rank: 3 };
    if (
      keyLower.includes("keyword") || keyLower.includes("spoof") ||
      keyLower.includes("typo") || keyLower.includes("tld") ||
      keyLower.includes("embed") || keyLower.includes("mismatch") ||
      keyLower.includes("punycode") || keyLower.includes("feed")
    ) {
      return { cls: "badge-warn", rank: 1 };
    }
    return { cls: "", rank: 2 };
  }

  const SOURCE_LABELS = {
    local: "Layer 1 — Local Heuristic",
    "local+api": "Layer 1 + 2 — Heuristic + API",
    api: "Layer 2 — Backend API",
    "domain-age": "Layer 2 — Domain Age (RDAP)",
    feed: "Layer 2 — Threat Feed",
    content: "Layer 3 — Page Content",
    blocklist: "Layer 0 — Personal Blocklist",
    expanded: "Expanded Short Link",
    "context-menu": "Right-Click Link Scan",
    demo: "Safe Simulation Demo",
  };

  function renderAttribution(breakdown) {
    const section = document.getElementById("attrSection");
    const list = document.getElementById("attrList");
    if (!section || !list) return;
    list.textContent = "";
    if (!Array.isArray(breakdown) || !breakdown.length) {
      section.style.display = "none";
      return;
    }
    section.style.display = "block";
    const sorted = [...breakdown].sort((a, b) => (b.points || 0) - (a.points || 0));
    const maxPts = Math.max(...sorted.map((b) => Number(b.points) || 0), 1);
    for (const item of sorted) {
      const pts = Number(item.points) || 0;
      const row = document.createElement("div");
      row.className = "attr-row";

      const name = document.createElement("div");
      name.className = "attr-name";
      name.textContent = item.signal;
      name.title = item.detail || item.signal;

      const bg = document.createElement("div");
      bg.className = "attr-bar-bg";
      const fg = document.createElement("div");
      fg.className = `attr-bar-fg ${item.severity === "medium" ? "medium" : item.severity === "low" ? "low" : ""}`;
      fg.style.width = `${Math.round((pts / maxPts) * 100)}%`;
      bg.appendChild(fg);

      const ptsEl = document.createElement("div");
      ptsEl.className = "attr-pts";
      ptsEl.textContent = `+${pts}`;

      row.appendChild(name);
      row.appendChild(bg);
      row.appendChild(ptsEl);
      list.appendChild(row);
    }
  }

  function renderPage(d) {
    currentRecord = d;
    const url = d.url || "Unknown";
    const prob = Math.max(0, Math.min(100, Number(d.probability) || 0));
    const features = d.features && typeof d.features === "object" ? d.features : {};

    const isPhishing =
      String(d.prediction || "").toLowerCase() === "phishing" ||
      String(features.Verdict || "").toUpperCase() === "PHISHING" ||
      (!d.prediction && !features.Verdict && prob >= PHISHING_THRESHOLD);

    const advice = document.getElementById("adviceBanner");
    if (advice) {
      if (isPhishing) {
        advice.className = "advice-banner danger";
        advice.textContent = "What should I do? Do NOT enter passwords, card details, or personal information on this site. Close the tab unless you are 100% certain the domain is legitimate.";
      } else if (prob >= 30) {
        advice.className = "advice-banner warn";
        advice.textContent = "Caution: This URL shows mild risk signals. Double-check the exact domain spelling before signing in.";
      } else {
        advice.className = "advice-banner safe";
        advice.textContent = "No major threats detected on this URL. Standard safe browsing practices still apply.";
      }
    }

    document.getElementById("detailUrl").textContent = url;
    document.getElementById("urlCard").className = `summary-card ${isPhishing ? "danger" : "safe"}`;
    document.getElementById("detailVerdict").textContent = isPhishing ? "PHISHING" : "LEGITIMATE";
    document.getElementById("verdictCard").className = `summary-card ${isPhishing ? "danger" : "safe"}`;
    document.getElementById("detailProb").textContent = `${prob}%${d.rawScore && d.rawScore > 100 ? ` (raw ${d.rawScore})` : ""}`;
    document.getElementById("detailSource").textContent = SOURCE_LABELS[d.source] || "Multi-Layer Engine";
    document.getElementById("timestamp").textContent = `Analyzed: ${new Date().toLocaleString()}`;

    const barEl = document.getElementById("detailBar");
    if (barEl) {
      const color = prob >= 70 ? "#c62828" : prob >= 40 ? "#f57c00" : "#2e7d32";
      setTimeout(() => {
        barEl.style.width = `${prob}%`;
        barEl.style.background = color;
      }, 60);
    }

    renderAttribution(d.breakdown);

    // Flagged-first feature table (zero innerHTML!)
    const tbody = document.getElementById("featuresBody");
    if (tbody) {
      tbody.textContent = "";
      const rows = Object.keys(features).map((k) => {
        let display = typeof features[k] === "object" ? JSON.stringify(features[k]) : String(features[k]);
        if (display.length > 220) display = display.slice(0, 220) + "…";
        const info = getBadgeInfo(k, display);
        return { k, display, cls: info.cls, rank: info.rank };
      });
      rows.sort((a, b) => a.rank - b.rank || a.k.localeCompare(b.k));

      if (!rows.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 2;
        td.style.textAlign = "center";
        td.style.color = "#888";
        td.textContent = "No feature breakdown available.";
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        for (const r of rows) {
          const tr = document.createElement("tr");
          const tdK = document.createElement("td");
          const strong = document.createElement("strong");
          strong.textContent = r.k;
          tdK.appendChild(strong);
          const tdV = document.createElement("td");
          if (r.cls) {
            const span = document.createElement("span");
            span.className = `badge ${r.cls}`;
            span.textContent = r.display;
            tdV.appendChild(span);
          } else {
            tdV.textContent = r.display;
          }
          tr.appendChild(tdK);
          tr.appendChild(tdV);
          tbody.appendChild(tr);
        }
      }
    }

    renderContentSignals(features);
  }

  function renderContentSignals(features) {
    const section = document.getElementById("contentSection");
    const card = document.getElementById("contentCard");
    if (!section || !card) return;
    const items = [];
    if (features["Password Field"] === "Yes") items.push({ text: "Password input field detected on page", bad: false });
    if (features["Form Action Mismatch"]) items.push({ text: `Form submits to different domain: ${String(features["Form Action Mismatch"])}`, bad: true });
    if (features["Hidden Iframes"]) items.push({ text: `${String(features["Hidden Iframes"])} hidden iframe(s) found`, bad: true });
    if (features["Suspicious Scripts"]) items.push({ text: `${String(features["Suspicious Scripts"])} script(s) from suspicious domains`, bad: true });
    if (features["Title Spoofing"]) items.push({ text: `Page title spoofs brand: ${String(features["Title Spoofing"])}`, bad: true });
    if (features["Spoofed Links"]) items.push({ text: `${String(features["Spoofed Links"])} link(s) display a different domain than they link to`, bad: true });
    if (features["Domain Age"] && features["Domain Age"] !== "Unknown") {
      const ageStr = String(features["Domain Age"]);
      items.push({ text: `Domain age: ${ageStr}`, bad: ageStr.toUpperCase().includes("NEW") });
    }
    section.style.display = "block";
    card.textContent = "";
    if (!items.length) {
      const span = document.createElement("span");
      span.style.color = "var(--muted)";
      span.textContent = "No page content anomalies or registration-age risks reported.";
      card.appendChild(span);
      return;
    }
    for (const item of items) {
      const div = document.createElement("div");
      div.style.marginBottom = "5px";
      div.style.color = item.bad ? "#c62828" : "inherit";
      div.style.fontWeight = item.bad ? "600" : "400";
      div.textContent = `• ${item.text}`;
      card.appendChild(div);
    }
  }

  async function enrichFromAPI(url, existing) {
    const baseUrls = getApiBaseUrls(currentSettings.backendUrl);
    for (const base of baseUrls) {
      try {
        const res = await fetch(`${base}/predict`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url }),
          signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) continue;
        const data = await res.json();
        if (data?.features && typeof data.features === "object") {
          renderPage({
            ...existing,
            reason: data.reason || existing.reason,
            probability: Math.max(Number(existing.probability) || 0, Number(data.probability) || 0),
            rawScore: data.raw_score ?? existing.rawScore,
            prediction: existing.prediction === "phishing" ? "phishing" : data.prediction,
            features: { ...(existing.features || {}), ...data.features },
            breakdown: Array.isArray(data.breakdown) && data.breakdown.length ? data.breakdown : existing.breakdown,
          });
          return;
        }
      } catch (_) {}
    }
  }

  async function fetchVirusTotal(url) {
    const vtStatus = document.getElementById("vtStatus");
    const vtEngines = document.getElementById("vtEngines");
    const vtLink = document.getElementById("vtLink");
    const vtCard = document.getElementById("vtCard");
    if (!vtStatus || !vtCard) return;

    const baseUrls = getApiBaseUrls(currentSettings.backendUrl);
    for (const base of baseUrls) {
      try {
        const res = await fetch(`${base}/virustotal`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url }),
          signal: AbortSignal.timeout(10000),
        });
        if (!res.ok) continue;
        const data = await res.json();
        const vt = data?.virustotal;
        if (!vt) continue;

        if (vt.error) {
          vtStatus.textContent = `VirusTotal: ${vt.error}`;
          vtEngines.textContent = "";
          if (vt.vt_link && /^https:\/\//i.test(vt.vt_link)) {
            vtLink.href = vt.vt_link;
            vtLink.style.display = "inline-block";
          }
          return;
        }

        const detected = Number(vt.engines_detected) || 0;
        const total = Number(vt.engines_total) || 0;
        const verdict = vt.verdict || "clean";
        if (verdict === "malicious") {
          vtCard.style.borderColor = "#e57373";
          vtStatus.style.color = "#c62828";
          vtStatus.textContent = `Flagged by ${detected} / ${total} security engines`;
        } else if (verdict === "suspicious") {
          vtCard.style.borderColor = "#ffb74d";
          vtStatus.style.color = "#e65100";
          vtStatus.textContent = `Suspicious — ${detected} / ${total} engines flagged`;
        } else {
          vtCard.style.borderColor = "#81c784";
          vtStatus.style.color = "#2e7d32";
          vtStatus.textContent = `Clean — 0 / ${total} engines flagged`;
        }
        vtEngines.textContent =
          `Malicious: ${Number(vt.malicious) || 0}  |  Suspicious: ${Number(vt.suspicious) || 0}  |  ` +
          `Harmless: ${Number(vt.harmless) || 0}  |  Undetected: ${Number(vt.undetected) || 0}`;
        if (vt.vt_link && /^https:\/\//i.test(vt.vt_link)) {
          vtLink.href = vt.vt_link;
          vtLink.style.display = "inline-block";
        }
        return;
      } catch (_) {}
    }
    vtStatus.textContent = "VirusTotal unavailable — backend offline";
  }

  themeBtn?.addEventListener("click", () => {
    const next = !document.body.classList.contains("dark");
    applyTheme(next);
    chrome.storage.local.set({ darkMode: next });
  });

  document.getElementById("backBtn")?.addEventListener("click", () => {
    if (window.history.length > 1) window.history.back();
    else window.close();
  });

  document.getElementById("dashBtn")?.addEventListener("click", () => {
    window.location.href = chrome.runtime.getURL("dashboard.html");
  });

  document.getElementById("copyJsonBtn")?.addEventListener("click", () => {
    if (!currentRecord) return;
    const text = JSON.stringify(currentRecord, null, 2);
    navigator.clipboard?.writeText(text).then(() => showToast("JSON report copied!"))
      .catch(() => showToast("Unable to copy JSON."));
  });

  const reportBtn = document.getElementById("reportBtn");
  reportBtn?.addEventListener("click", () => {
    const url = currentRecord?.url || "";
    if (!url || !/^https?:\/\//i.test(url)) {
      showToast("No valid URL to report.");
      return;
    }
    reportBtn.disabled = true;
    reportBtn.textContent = "Reporting...";
    chrome.runtime.sendMessage({ action: "reportSite", url }, (resp) => {
      if (resp?.success && resp.backendSaved) {
        reportBtn.textContent = "Reported to Server";
        showToast("Report sent to server");
      } else if (resp?.success) {
        reportBtn.textContent = "Saved Locally (Offline)";
        showToast("Saved locally — backend offline");
      } else {
        reportBtn.textContent = "Report Failed";
        reportBtn.disabled = false;
        showToast("Could not submit report");
      }
    });
  });

  chrome.storage.local.get(["detectionRecords", "lastDetection", "settings", "darkMode"], (res) => {
    applyTheme(res?.darkMode);
    currentSettings = { ...DEFAULT_SETTINGS, ...(res?.settings || {}) };
    const records = res?.detectionRecords || {};
    const d = (detId && records[detId]) ? records[detId] : (res?.lastDetection || {});

    renderPage(d);

    if (d.url && /^https?:\/\//i.test(d.url)) {
      fetchVirusTotal(d.url);
      const f = d.features || {};
      if (Object.keys(f).length < 4 || !f["Domain Age"] || f["Domain Age"] === "Unknown" || !d.breakdown?.length) {
        enrichFromAPI(d.url, d);
      }
    }

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (changes.darkMode) applyTheme(changes.darkMode.newValue);
      if (detId && changes.detectionRecords?.newValue?.[detId]) {
        renderPage(changes.detectionRecords.newValue[detId]);
      } else if (!detId && changes.lastDetection?.newValue) {
        renderPage(changes.lastDetection.newValue);
      }
    });
  });
});
