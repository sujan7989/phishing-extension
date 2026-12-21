document.addEventListener("DOMContentLoaded", () => {
  const { DEFAULT_SETTINGS, PHISHING_THRESHOLD, getApiBaseUrls } = window.PhishGuardDetector;
  const params = new URLSearchParams(window.location.search);
  const detId = params.get("id") || "";

  let currentRecord = null;
  let currentSettings = { ...DEFAULT_SETTINGS };

  function getBadgeClass(key, valStr) {
    const keyLower = key.toLowerCase();
    const valLower = valStr.toLowerCase();

    if (keyLower.includes("https")) {
      return valLower === "yes" ? "badge-no" : "badge-yes";
    }
    if (keyLower.includes("domain age")) {
      if (valLower.includes("new")) return "badge-yes";
      if (valLower.includes("recent")) return "badge-warn";
      return "";
    }
    if (valLower === "phishing") return "badge-yes";
    if (valLower === "legitimate" || valLower === "none" || valLower === "0") return "badge-no";
    if (valLower === "yes" || valLower.startsWith("yes (")) return "badge-yes";
    if (valLower === "no") return "badge-no";
    if (
      keyLower.includes("keyword") ||
      keyLower.includes("spoof") ||
      keyLower.includes("typo") ||
      keyLower.includes("tld") ||
      keyLower.includes("embed") ||
      keyLower.includes("mismatch") ||
      keyLower.includes("punycode")
    ) {
      return "badge-warn";
    }
    return "";
  }

  function renderPage(d) {
    currentRecord = d;
    const url = d.url || "Unknown";
    const reason = d.reason || "No suspicious patterns detected";
    const prob = Math.max(0, Math.min(100, Number(d.probability) || 0));
    const features = d.features && typeof d.features === "object" ? d.features : {};

    const isPhishing =
      String(d.prediction || "").toLowerCase() === "phishing" ||
      String(features.Verdict || "").toUpperCase() === "PHISHING" ||
      (!d.prediction && !features.Verdict && prob >= PHISHING_THRESHOLD);

    const urlEl = document.getElementById("detailUrl");
    const urlCard = document.getElementById("urlCard");
    const verdictEl = document.getElementById("detailVerdict");
    const verdictCard = document.getElementById("verdictCard");
    const probEl = document.getElementById("detailProb");
    const barEl = document.getElementById("detailBar");
    const reasonEl = document.getElementById("detailReason");
    const tsEl = document.getElementById("timestamp");

    if (urlEl) urlEl.textContent = url;
    if (urlCard) urlCard.className = `summary-card ${isPhishing ? "danger" : "safe"}`;
    if (verdictEl) verdictEl.textContent = isPhishing ? "PHISHING" : "LEGITIMATE";
    if (verdictCard) verdictCard.className = `summary-card ${isPhishing ? "danger" : "safe"}`;
    if (probEl) probEl.textContent = `${prob}%`;
    if (reasonEl) reasonEl.textContent = reason;
    if (tsEl) tsEl.textContent = `Analyzed: ${new Date().toLocaleString()}`;

    if (barEl) {
      const color = prob >= 70 ? "#c62828" : prob >= 40 ? "#f57c00" : "#2e7d32";
      setTimeout(() => {
        barEl.style.width = `${prob}%`;
        barEl.style.background = color;
      }, 80);
    }

    // Features table (safe DOM construction — zero innerHTML XSS)
    const tbody = document.getElementById("featuresBody");
    if (tbody) {
      tbody.textContent = "";
      const keys = Object.keys(features);
      if (!keys.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 2;
        td.style.textAlign = "center";
        td.style.color = "#888";
        td.textContent = "No feature breakdown available.";
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        for (const k of keys) {
          const raw = features[k];
          let display = typeof raw === "object" ? JSON.stringify(raw) : String(raw);
          if (display.length > 220) display = display.slice(0, 220) + "…";

          const tr = document.createElement("tr");
          const tdKey = document.createElement("td");
          const strong = document.createElement("strong");
          strong.textContent = k;
          tdKey.appendChild(strong);

          const tdVal = document.createElement("td");
          const badgeCls = getBadgeClass(k, display);
          if (badgeCls) {
            const span = document.createElement("span");
            span.className = `badge ${badgeCls}`;
            span.textContent = display;
            tdVal.appendChild(span);
          } else {
            tdVal.textContent = display;
          }

          tr.appendChild(tdKey);
          tr.appendChild(tdVal);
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
    if (features["Password Field"] === "Yes") {
      items.push({ text: "Password input field detected on page", bad: false });
    }
    if (features["Form Action Mismatch"]) {
      items.push({ text: `Form submits to different domain: ${String(features["Form Action Mismatch"])}`, bad: true });
    }
    if (features["Hidden Iframes"]) {
      items.push({ text: `${String(features["Hidden Iframes"])} hidden iframe(s) found`, bad: true });
    }
    if (features["Suspicious Scripts"]) {
      items.push({ text: `${String(features["Suspicious Scripts"])} script(s) from suspicious domains`, bad: true });
    }
    if (features["Title Spoofing"]) {
      items.push({ text: `Page title spoofs brand: ${String(features["Title Spoofing"])}`, bad: true });
    }
    if (features["Domain Age"] && features["Domain Age"] !== "Unknown") {
      const ageStr = String(features["Domain Age"]);
      items.push({ text: `Domain age: ${ageStr}`, bad: ageStr.toUpperCase().includes("NEW") });
    }

    section.style.display = "block";
    card.textContent = "";
    if (!items.length) {
      const span = document.createElement("span");
      span.style.color = "#888";
      span.textContent = "No page content anomalies or registration-age risks reported.";
      card.appendChild(span);
      return;
    }

    for (const item of items) {
      const div = document.createElement("div");
      div.style.marginBottom = "6px";
      div.style.color = item.bad ? "#c62828" : "#333";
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
          const merged = {
            ...existing,
            reason: data.reason || existing.reason,
            probability: Math.max(Number(existing.probability) || 0, Number(data.probability) || 0),
            prediction: existing.prediction === "phishing" ? "phishing" : data.prediction,
            features: { ...(existing.features || {}), ...data.features },
          };
          renderPage(merged);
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
          vtCard.style.background = "#fff5f5";
          vtCard.style.borderColor = "#ef9a9a";
          vtStatus.style.color = "#c62828";
          vtStatus.textContent = `Flagged by ${detected} / ${total} security engines`;
        } else if (verdict === "suspicious") {
          vtCard.style.background = "#fff8e1";
          vtCard.style.borderColor = "#ffe082";
          vtStatus.style.color = "#e65100";
          vtStatus.textContent = `Suspicious — ${detected} / ${total} engines flagged`;
        } else {
          vtCard.style.background = "#f1f8e9";
          vtCard.style.borderColor = "#a5d6a7";
          vtStatus.style.color = "#2e7d32";
          vtStatus.textContent = `Clean — 0 / ${total} engines flagged`;
        }

        vtEngines.textContent =
          `Malicious: ${Number(vt.malicious) || 0}  |  ` +
          `Suspicious: ${Number(vt.suspicious) || 0}  |  ` +
          `Harmless: ${Number(vt.harmless) || 0}  |  ` +
          `Undetected: ${Number(vt.undetected) || 0}`;

        if (vt.vt_link && /^https:\/\//i.test(vt.vt_link)) {
          vtLink.href = vt.vt_link;
          vtLink.style.display = "inline-block";
        }
        return;
      } catch (_) {}
    }

    vtStatus.textContent = "VirusTotal unavailable — backend offline";
  }

  // Bind buttons once
  const backBtn = document.getElementById("backBtn");
  backBtn?.addEventListener("click", () => {
    if (window.history.length > 1) window.history.back();
    else window.close();
  });

  const dashBtn = document.getElementById("dashBtn");
  dashBtn?.addEventListener("click", () => {
    window.location.href = chrome.runtime.getURL("dashboard.html");
  });

  const reportBtn = document.getElementById("reportBtn");
  reportBtn?.addEventListener("click", () => {
    const url = currentRecord?.url || "";
    if (!url || !/^https?:\/\//i.test(url)) {
      alert("No valid URL to report.");
      return;
    }
    reportBtn.disabled = true;
    reportBtn.textContent = "Reporting...";
    chrome.runtime.sendMessage({ action: "reportSite", url }, (resp) => {
      if (resp?.success && resp.backendSaved) {
        reportBtn.textContent = "Reported to Server";
      } else if (resp?.success) {
        reportBtn.textContent = "Saved Locally (Offline)";
      } else {
        reportBtn.textContent = "Report Failed";
        reportBtn.disabled = false;
      }
    });
  });

  // Load detection record & settings
  chrome.storage.local.get(["detectionRecords", "lastDetection", "settings"], (res) => {
    currentSettings = { ...DEFAULT_SETTINGS, ...(res?.settings || {}) };
    const records = res?.detectionRecords || {};
    const d = (detId && records[detId]) ? records[detId] : (res?.lastDetection || {});

    renderPage(d);

    if (d.url && /^https?:\/\//i.test(d.url)) {
      fetchVirusTotal(d.url);
      const f = d.features || {};
      if (Object.keys(f).length < 4 || !f["Domain Age"] || f["Domain Age"] === "Unknown") {
        enrichFromAPI(d.url, d);
      }
    }

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (detId && changes.detectionRecords?.newValue?.[detId]) {
        renderPage(changes.detectionRecords.newValue[detId]);
      } else if (!detId && changes.lastDetection?.newValue) {
        renderPage(changes.lastDetection.newValue);
      }
    });
  });
});
