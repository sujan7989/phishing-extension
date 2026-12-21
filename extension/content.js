/* ============================================================
 * PhishGuard Content Script (v2.0.0)
 * Runs at document_idle on http/https pages and reports
 * high-signal phishing indicators to the background worker.
 * ============================================================ */

(function () {
  "use strict";

  if (location.protocol !== "http:" && location.protocol !== "https:") return;
  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.id) return;

  const MULTI_PART_SUFFIXES = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.nz", "net.nz", "org.nz",
    "com.br", "net.br", "org.br",
    "com.mx", "co.za", "com.sg", "com.hk", "co.kr", "co.id",
    "com.tr", "com.ar", "co.th", "com.my", "com.ph", "com.vn",
    "com.pk", "com.ng", "com.eg", "eu.org",
  ]);

  const SUSPICIOUS_SCRIPT_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
    ".click", ".loan", ".fake", ".phish", ".zip", ".mov",
  ];

  // Distinctive brands only (exclude generic words like "bank")
  const SPOOF_BRANDS = [
    "paypal", "amazon", "apple", "microsoft", "google",
    "facebook", "instagram", "netflix", "chase", "wellsfargo",
    "citibank", "coinbase", "binance", "metamask",
  ];

  function getRootParts(hostname) {
    const h = (hostname || "").toLowerCase().replace(/\.+$/, "");
    const parts = h.split(".").filter(Boolean);
    if (parts.length <= 2) return { domain: parts[0] || "", root: h };
    const last2 = parts.slice(-2).join(".");
    if (parts.length >= 3 && MULTI_PART_SUFFIXES.has(last2)) {
      return {
        domain: parts[parts.length - 3],
        root: `${parts[parts.length - 3]}.${last2}`,
      };
    }
    return {
      domain: parts[parts.length - 2],
      root: last2,
    };
  }

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function analyzePage() {
    const signals = {};
    let riskScore = 0;

    try {
      const hostname = location.hostname.toLowerCase();
      const { domain: pageDomain, root: pageRoot } = getRootParts(hostname);

      // 1. Password input fields
      const passwordFields = document.querySelectorAll("input[type='password']");
      if (passwordFields.length > 0) {
        signals.hasPasswordField = true;
        riskScore += 10;
      }

      // 2. Forms submitting to a DIFFERENT root domain (ignores same-org SSO subdomains)
      const forms = document.querySelectorAll("form");
      for (const form of forms) {
        const rawAction = (form.getAttribute("action") || "").trim();
        if (!rawAction || /^(#|\/|\?|javascript:|mailto:)/i.test(rawAction)) continue;
        try {
          const actionUrl = new URL(rawAction, location.href);
          if (actionUrl.protocol !== "http:" && actionUrl.protocol !== "https:") continue;
          const { root: actionRoot } = getRootParts(actionUrl.hostname);
          if (actionRoot && actionRoot !== pageRoot) {
            signals.formActionMismatch = actionUrl.hostname.toLowerCase();
            riskScore += form.querySelector("input[type='password']") ? 45 : 30;
            break;
          }
        } catch (_) {}
      }

      // 3. Hidden iframes (track count; only add risk weight if suspicious or paired with credential signals)
      const iframes = document.querySelectorAll("iframe");
      let hiddenIframes = 0;
      let suspiciousHiddenIframes = 0;
      iframes.forEach((f) => {
        const style = window.getComputedStyle(f);
        const width = parseFloat(style.width) || 0;
        const height = parseFloat(style.height) || 0;
        const isHidden =
          style.display === "none" ||
          style.visibility === "hidden" ||
          style.opacity === "0" ||
          (width <= 2 && height <= 2);
        if (isHidden) {
          hiddenIframes++;
          const src = (f.getAttribute("src") || "").toLowerCase();
          if (src.startsWith("data:") || src.startsWith("javascript:")) {
            suspiciousHiddenIframes++;
          } else if (src.startsWith("http")) {
            try {
              const iHost = new URL(src).hostname.toLowerCase();
              if (SUSPICIOUS_SCRIPT_TLDS.some((t) => iHost.endsWith(t))) {
                suspiciousHiddenIframes++;
              }
            } catch (_) {}
          }
        }
      });
      if (hiddenIframes > 0) {
        signals.hiddenIframes = hiddenIframes;
        if (suspiciousHiddenIframes > 0) riskScore += 25;
      }

      // 4. External scripts from suspicious TLDs (check actual hostname suffix, not substring!)
      const scripts = document.querySelectorAll("script[src]");
      let suspiciousScripts = 0;
      scripts.forEach((s) => {
        const rawSrc = (s.getAttribute("src") || "").trim();
        if (!rawSrc) return;
        try {
          const srcUrl = new URL(rawSrc, location.href);
          const sHost = srcUrl.hostname.toLowerCase();
          if (SUSPICIOUS_SCRIPT_TLDS.some((t) => sHost.endsWith(t))) {
            suspiciousScripts++;
          }
        } catch (_) {}
      });
      if (suspiciousScripts > 0) {
        signals.suspiciousScripts = suspiciousScripts;
        riskScore += 15;
      }

      // 5. Whole-word brand spoofing in page title (only when password field present or mismatch)
      const title = (document.title || "").toLowerCase();
      if (title) {
        for (const brand of SPOOF_BRANDS) {
          const re = new RegExp(`\\b${escapeRegex(brand)}\\b`, "i");
          if (re.test(title) && !pageDomain.includes(brand)) {
            signals.titleSpoofing = brand;
            if (signals.hasPasswordField || signals.formActionMismatch) {
              riskScore += 30;
            } else {
              riskScore += 10;
            }
            break;
          }
        }
      }

      // Only add minor hidden iframe risk when combined with credential/spoofing signals
      if (hiddenIframes > 0 && suspiciousHiddenIframes === 0 && (signals.formActionMismatch || signals.titleSpoofing)) {
        riskScore += 10;
      }

      if (Object.keys(signals).length > 0 && chrome.runtime && chrome.runtime.id) {
        chrome.runtime.sendMessage({
          action: "contentSignals",
          url: location.href,
          signals,
          riskScore: Math.min(riskScore, 100),
        }).catch(() => {});
      }
    } catch (_) {
      // Never interfere with normal page execution
    }
  }

  analyzePage();
})();
