/* ============================================================
 * PhishGuard Content Script (v2.5.0)
 * Layer 3 checks on loaded http/https pages:
 *   1. Password fields
 *   2. Cross-root-domain form actions (ignores same-org SSO)
 *   3. Hidden/data/suspicious iframes
 *   4. Scripts from suspicious TLDs (hostname suffix check)
 *   5. Whole-word brand title spoofing
 *   6. Anchor-text mismatch spoofing (displays paypal.com, links elsewhere)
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

  const SPOOF_BRANDS = [
    "paypal", "amazon", "apple", "microsoft", "google",
    "facebook", "instagram", "netflix", "chase", "wellsfargo",
    "citibank", "coinbase", "binance", "metamask",
  ];

  // Legitimate link-wrapping / redirect domains excluded from anchor-text warnings
  const REDIRECT_WRAPPERS = new Set([
    "google.com", "facebook.com", "t.co", "lnkd.in", "bit.ly",
    "tinyurl.com", "outlook.com", "office.com", "safelinks.protection.outlook.com",
    "urldefense.proofpoint.com", "sendgrid.net", "mailchi.mp",
  ]);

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
    return { domain: parts[parts.length - 2], root: last2 };
  }

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function extractDisplayedDomain(text) {
    const t = (text || "").trim();
    if (!t || t.length > 180 || /\s/.test(t)) return null;
    // Match URL-like or domain-like anchor text (e.g. "https://paypal.com" or "www.paypal.com/login")
    const m = /^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24})(?:[/:?#]|$)/i.exec(t);
    if (!m) return null;
    return m[1].toLowerCase();
  }

  function scanAnchorMismatches(highlightLinks) {
    const anchors = document.querySelectorAll("a[href]");
    let count = 0;
    const sample = [];

    for (const a of anchors) {
      const href = (a.getAttribute("href") || "").trim();
      if (!href || /^(#|\/|\?|javascript:|mailto:|tel:)/i.test(href)) continue;

      const displayedHost = extractDisplayedDomain(a.textContent || "");
      if (!displayedHost) continue;

      try {
        const hrefUrl = new URL(href, location.href);
        if (hrefUrl.protocol !== "http:" && hrefUrl.protocol !== "https:") continue;

        const { root: shownRoot } = getRootParts(displayedHost);
        const { root: targetRoot } = getRootParts(hrefUrl.hostname);
        if (!shownRoot || !targetRoot || shownRoot === targetRoot) continue;
        if (REDIRECT_WRAPPERS.has(targetRoot) || REDIRECT_WRAPPERS.has(hrefUrl.hostname.toLowerCase())) continue;

        count++;
        if (sample.length < 3) sample.push(`${shownRoot} → ${targetRoot}`);

        if (highlightLinks && a.style && !a.dataset?.phishguardFlagged) {
          if (a.dataset) a.dataset.phishguardFlagged = "1";
          a.style.outline = "2px dashed #c62828";
          a.style.outlineOffset = "2px";
          a.style.borderRadius = "3px";
          a.title = `PhishGuard warning: text says "${shownRoot}" but links to "${hrefUrl.hostname}"`;
        }
      } catch (_) {}
    }

    return { count, sample };
  }

  function analyzePage(highlightLinks = true) {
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

      // 2. Cross-root-domain form actions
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

      // 3. Hidden / data / suspicious iframes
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

      // 4. External scripts from suspicious TLDs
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

      // 5. Whole-word brand spoofing in page title
      const title = (document.title || "").toLowerCase();
      if (title) {
        for (const brand of SPOOF_BRANDS) {
          const re = new RegExp(`\\b${escapeRegex(brand)}\\b`, "i");
          if (re.test(title) && !pageDomain.includes(brand)) {
            signals.titleSpoofing = brand;
            riskScore += (signals.hasPasswordField || signals.formActionMismatch) ? 30 : 10;
            break;
          }
        }
      }

      // 6. Anchor-text mismatch spoofing
      const anchorResult = scanAnchorMismatches(highlightLinks);
      if (anchorResult.count > 0) {
        signals.anchorMismatches = anchorResult.count;
        signals.anchorSample = anchorResult.sample[0] || "";
        riskScore += 20;
      }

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
      // Never break host page behavior
    }
  }

  // Respect linkHighlightEnabled setting if storage is available (VM tests may not mock storage)
  if (chrome.storage?.local?.get) {
    chrome.storage.local.get({ settings: { enabled: true, contentAnalysisEnabled: true, linkHighlightEnabled: true } }, (res) => {
      const s = res?.settings || {};
      if (s.enabled === false || s.contentAnalysisEnabled === false) return;
      analyzePage(s.linkHighlightEnabled !== false);
    });
  } else {
    analyzePage(true);
  }
})();
