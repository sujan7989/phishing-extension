document.addEventListener("DOMContentLoaded", () => {
  const blockedUrlEl = document.getElementById("blockedUrl");
  const reasonEl = document.getElementById("reasonText");
  const riskBar = document.getElementById("riskBar");
  const riskLabel = document.getElementById("riskLabel");
  const goBackBtn = document.getElementById("goBackBtn");
  const detailsBtn = document.getElementById("detailsBtn");
  const dashboardBtn = document.getElementById("dashboardBtn");
  const trustBtn = document.getElementById("trustBtn");
  const reportBtn = document.getElementById("reportBtn");
  const copyUrlBtn = document.getElementById("copyUrlBtn");
  const countdownEl = document.getElementById("countdown");
  const cancelTimerBtn = document.getElementById("cancelTimerBtn");
  const warningCard = document.getElementById("warningCard");

  const params = new URLSearchParams(window.location.search);
  const detId = params.get("id") || "";

  let timer = null;
  let timerStopped = false;
  let hovered = false;

  function stopCountdown(message = "Stay safe — do not proceed.") {
    timerStopped = true;
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    if (countdownEl) countdownEl.textContent = message;
    if (cancelTimerBtn) cancelTimerBtn.style.display = "none";
  }

  function applyDetection(d) {
    const url = d.url || "Unknown site";
    const reason = d.reason || "Suspicious patterns detected";
    const prob = Math.max(0, Math.min(100, Number(d.probability) || 0));
    const color = prob >= 70 ? "#c62828" : prob >= 40 ? "#f57c00" : "#2e7d32";

    if (blockedUrlEl) blockedUrlEl.textContent = url;
    if (reasonEl) reasonEl.textContent = reason;
    if (riskBar && riskLabel) {
      setTimeout(() => {
        riskBar.style.width = `${prob}%`;
        riskBar.style.background = color;
        riskLabel.textContent = `${prob}% risk`;
        riskLabel.style.color = color;
      }, 80);
    }
  }

  chrome.storage.local.get(["detectionRecords", "lastDetection", "settings"], (data) => {
    const records = data?.detectionRecords || {};
    const d = (detId && records[detId]) ? records[detId] : (data?.lastDetection || {});
    const settings = { autoCloseWarning: true, autoCloseSeconds: 15, ...(data?.settings || {}) };
    const url = d.url || "";

    applyDetection(d);

    // Keep synced if background API enriches this exact record
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (detId && changes.detectionRecords?.newValue?.[detId]) {
        applyDetection(changes.detectionRecords.newValue[detId]);
      } else if (!detId && changes.lastDetection?.newValue) {
        applyDetection(changes.lastDetection.newValue);
      }
    });

    // Optional auto-close countdown (pauses when tab hidden or hovered)
    let seconds = Math.max(5, Math.min(120, Number(settings.autoCloseSeconds) || 15));
    if (settings.autoCloseWarning) {
      if (countdownEl) countdownEl.textContent = `Closing tab in ${seconds} seconds...`;
      if (cancelTimerBtn) cancelTimerBtn.style.display = "inline-block";

      timer = setInterval(() => {
        if (timerStopped || document.hidden || hovered) return;
        seconds--;
        if (countdownEl) {
          countdownEl.textContent = `Closing tab in ${seconds} second${seconds !== 1 ? "s" : ""}...`;
        }
        if (seconds <= 0) {
          stopCountdown("Closing tab...");
          chrome.runtime.sendMessage({ action: "closeTab" }, () => {
            if (chrome.runtime.lastError) window.history.back();
          });
        }
      }, 1000);

      warningCard?.addEventListener("mouseenter", () => { hovered = true; });
      warningCard?.addEventListener("mouseleave", () => { hovered = false; });
      cancelTimerBtn?.addEventListener("click", () => stopCountdown("Auto-close cancelled."));
    }

    copyUrlBtn?.addEventListener("click", () => {
      stopCountdown();
      if (!url) return;
      const done = () => {
        copyUrlBtn.textContent = "Copied!";
        setTimeout(() => { copyUrlBtn.textContent = "Copy URL"; }, 1500);
      };
      if (navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(url).then(done).catch(() => {
          const ta = document.createElement("textarea");
          ta.value = url;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
          done();
        });
      }
    });

    goBackBtn?.addEventListener("click", () => {
      stopCountdown();
      chrome.runtime.sendMessage({ action: "closeTab" }, () => {
        if (chrome.runtime.lastError) window.history.back();
      });
    });

    detailsBtn?.addEventListener("click", () => {
      stopCountdown();
      const targetId = d.id || detId;
      const q = targetId ? `?id=${encodeURIComponent(targetId)}` : "";
      window.location.href = chrome.runtime.getURL(`details.html${q}`);
    });

    dashboardBtn?.addEventListener("click", () => {
      stopCountdown();
      window.location.href = chrome.runtime.getURL("dashboard.html");
    });

    trustBtn?.addEventListener("click", () => {
      stopCountdown();
      if (!url || !/^https?:\/\//i.test(url)) {
        alert("Cannot trust this URL.");
        return;
      }
      let hostname = "";
      try { hostname = new URL(url).hostname.toLowerCase(); } catch (_) {
        alert("Invalid URL.");
        return;
      }
      if (!confirm(`Add "${hostname}" to your trusted domains?\n\nOnly proceed if you are certain this website is legitimate.`)) {
        return;
      }
      chrome.storage.local.get({ trustedDomains: [] }, (res) => {
        const trusted = Array.isArray(res.trustedDomains) ? [...res.trustedDomains] : [];
        if (!trusted.includes(hostname)) trusted.push(hostname);
        chrome.storage.local.set({ trustedDomains: trusted }, () => {
          trustBtn.textContent = "Trusted — Redirecting...";
          trustBtn.disabled = true;
          setTimeout(() => { window.location.href = url; }, 400);
        });
      });
    });

    reportBtn?.addEventListener("click", () => {
      stopCountdown();
      if (!url || !/^https?:\/\//i.test(url)) {
        alert("No valid site URL to report.");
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
  });
});
