document.addEventListener("DOMContentLoaded", () => {
  const blockedUrlEl = document.getElementById("blockedUrl");
  const reasonEl = document.getElementById("reasonText");
  const signalChipsEl = document.getElementById("signalChips");
  const demoTag = document.getElementById("demoTag");
  const riskBar = document.getElementById("riskBar");
  const riskLabel = document.getElementById("riskLabel");
  const goBackBtn = document.getElementById("goBackBtn");
  const detailsBtn = document.getElementById("detailsBtn");
  const dashboardBtn = document.getElementById("dashboardBtn");
  const trustBtn = document.getElementById("trustBtn");
  const trustConfirm = document.getElementById("trustConfirm");
  const trustConfirmText = document.getElementById("trustConfirmText");
  const trustYesBtn = document.getElementById("trustYesBtn");
  const trustNoBtn = document.getElementById("trustNoBtn");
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
  let currentUrl = "";

  function stopCountdown(message = "Stay safe — do not proceed.") {
    timerStopped = true;
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    if (countdownEl) countdownEl.textContent = message;
    if (cancelTimerBtn) cancelTimerBtn.style.display = "none";
  }

  function renderChips(breakdown) {
    if (!signalChipsEl) return;
    signalChipsEl.textContent = "";
    if (!Array.isArray(breakdown) || !breakdown.length) return;
    for (const item of breakdown.slice(0, 5)) {
      const chip = document.createElement("span");
      chip.className = `chip ${item.severity === "medium" || item.severity === "low" ? "medium" : ""}`;
      chip.textContent = `${item.signal}: +${item.points}`;
      signalChipsEl.appendChild(chip);
    }
  }

  function applyDetection(d) {
    currentUrl = d.url || "";
    const reason = d.reason || "Suspicious patterns detected";
    const prob = Math.max(0, Math.min(100, Number(d.probability) || 0));
    const color = prob >= 70 ? "#c62828" : prob >= 40 ? "#f57c00" : "#2e7d32";

    if (blockedUrlEl) blockedUrlEl.textContent = currentUrl || "Unknown site";
    if (reasonEl) reasonEl.textContent = reason;
    if (demoTag) demoTag.style.display = d.source === "demo" ? "inline-block" : "none";
    renderChips(d.breakdown);

    if (riskBar && riskLabel) {
      setTimeout(() => {
        riskBar.style.width = `${prob}%`;
        riskBar.style.background = color;
        riskLabel.textContent = `${prob}% risk`;
        riskLabel.style.color = color;
      }, 60);
    }
  }

  chrome.storage.local.get(["detectionRecords", "lastDetection", "settings", "darkMode"], (data) => {
    if (data?.darkMode) document.body.classList.add("dark");

    const records = data?.detectionRecords || {};
    const d = (detId && records[detId]) ? records[detId] : (data?.lastDetection || {});
    const settings = { autoCloseWarning: true, autoCloseSeconds: 15, ...(data?.settings || {}) };

    applyDetection(d);

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (changes.darkMode) document.body.classList.toggle("dark", Boolean(changes.darkMode.newValue));
      if (detId && changes.detectionRecords?.newValue?.[detId]) {
        applyDetection(changes.detectionRecords.newValue[detId]);
      } else if (!detId && changes.lastDetection?.newValue) {
        applyDetection(changes.lastDetection.newValue);
      }
    });

    let seconds = Math.max(5, Math.min(120, Number(settings.autoCloseSeconds) || 15));
    if (settings.autoCloseWarning && d.source !== "demo") {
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
    } else if (d.source === "demo") {
      if (countdownEl) countdownEl.textContent = "Simulated demo block — auto-close disabled.";
    }

    copyUrlBtn?.addEventListener("click", () => {
      stopCountdown();
      if (!currentUrl) return;
      const done = () => {
        copyUrlBtn.textContent = "Copied!";
        setTimeout(() => { copyUrlBtn.textContent = "Copy"; }, 1400);
      };
      if (navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(currentUrl).then(done).catch(() => {
          const ta = document.createElement("textarea");
          ta.value = currentUrl;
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

    // Inline confirmation bar (no native browser confirmation dialog)
    trustBtn?.addEventListener("click", () => {
      stopCountdown();
      if (!currentUrl || !/^https?:\/\//i.test(currentUrl)) return;
      let hostname = "";
      try { hostname = new URL(currentUrl).hostname.toLowerCase(); } catch (_) { return; }
      if (trustConfirmText) {
        trustConfirmText.textContent = `Add "${hostname}" to trusted domains and proceed?`;
      }
      if (trustConfirm) trustConfirm.style.display = "flex";
    });

    trustNoBtn?.addEventListener("click", () => {
      if (trustConfirm) trustConfirm.style.display = "none";
    });

    trustYesBtn?.addEventListener("click", () => {
      if (!currentUrl || !/^https?:\/\//i.test(currentUrl)) return;
      let hostname = "";
      try { hostname = new URL(currentUrl).hostname.toLowerCase(); } catch (_) { return; }
      chrome.storage.local.get({ trustedDomains: [] }, (res) => {
        const trusted = Array.isArray(res.trustedDomains) ? [...res.trustedDomains] : [];
        if (!trusted.includes(hostname)) trusted.push(hostname);
        chrome.storage.local.set({ trustedDomains: trusted }, () => {
          if (trustConfirm) trustConfirm.style.display = "none";
          trustBtn.textContent = "Trusted — Redirecting...";
          trustBtn.disabled = true;
          setTimeout(() => { window.location.href = currentUrl; }, 350);
        });
      });
    });

    reportBtn?.addEventListener("click", () => {
      stopCountdown();
      if (!currentUrl || !/^https?:\/\//i.test(currentUrl)) return;
      reportBtn.disabled = true;
      reportBtn.textContent = "Reporting...";
      chrome.runtime.sendMessage({ action: "reportSite", url: currentUrl }, (resp) => {
        if (resp?.success && resp.backendSaved) reportBtn.textContent = "Reported to Server";
        else if (resp?.success) reportBtn.textContent = "Saved Locally (Offline)";
        else {
          reportBtn.textContent = "Report Failed";
          reportBtn.disabled = false;
        }
      });
    });
  });
});
