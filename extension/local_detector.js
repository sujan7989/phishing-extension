/* ============================================================
 * PhishGuard Local Detection Engine (v2.5.0)
 * Mirrors backend/detector.py with exact score attribution
 * (`breakdown`), Unicode homograph detection, and shortener check.
 * ============================================================ */

(function (global) {
  "use strict";

  const DEFAULT_BACKEND_URL = "https://phishing-extension-tib4.onrender.com";

  const DEFAULT_SETTINGS = {
    enabled: true,
    contentAnalysisEnabled: true,
    linkHighlightEnabled: true,
    notificationsEnabled: true,
    autoCloseWarning: true,
    autoCloseSeconds: 15,
    backendUrl: DEFAULT_BACKEND_URL,
  };

  const PHISHING_THRESHOLD = 55;

  const SAFE_DOMAINS = [
    "google.com", "google.co.in", "google.co.uk", "google.com.au",
    "googleapis.com", "googleusercontent.com", "gstatic.com",
    "youtube.com", "youtu.be", "facebook.com", "fb.com", "twitter.com", "x.com",
    "instagram.com", "linkedin.com", "github.com", "githubusercontent.com",
    "gitlab.com", "bitbucket.org", "microsoft.com", "microsoftonline.com",
    "apple.com", "apple.co.uk", "amazon.com", "amazon.in", "amazon.co.uk",
    "wikipedia.org", "wikimedia.org", "reddit.com", "netflix.com",
    "stackoverflow.com", "stackexchange.com", "openai.com", "chatgpt.com",
    "anthropic.com", "claude.ai", "perplexity.ai", "huggingface.co",
    "kaggle.com", "bing.com", "duckduckgo.com", "brave.com", "yahoo.com",
    "whatsapp.com", "whatsapp.net", "telegram.org", "zoom.us", "zoom.com",
    "dropbox.com", "paypal.com", "paypal.co.uk", "ebay.com", "walmart.com",
    "adobe.com", "salesforce.com", "wordpress.com", "shopify.com",
    "stripe.com", "stripe.dev", "auth0.com", "okta.com",
    "twitch.tv", "discord.com", "discord.gg", "spotify.com",
    "pinterest.com", "tumblr.com", "quora.com", "medium.com",
    "nytimes.com", "bbc.com", "bbc.co.uk", "cnn.com", "reuters.com",
    "theguardian.com", "ndtv.com", "timesofindia.com", "thehindu.com",
    "indiatimes.com", "hindustantimes.com", "indianexpress.com",
    "techcrunch.com", "theverge.com", "wired.com", "arstechnica.com",
    "office.com", "live.com", "outlook.com", "hotmail.com", "gmail.com",
    "cloudflare.com", "cloudflare.net", "amazonaws.com", "azure.com",
    "heroku.com", "ilovepdf.com", "smallpdf.com", "canva.com", "figma.com",
    "notion.so", "notion.com", "linear.app", "trello.com", "slack.com",
    "slack-edge.com", "atlassian.com", "jira.com", "confluence.com",
    "npmjs.com", "pypi.org", "docker.com", "vercel.com", "netlify.com",
    "digitalocean.com", "render.com", "railway.app", "fly.io", "supabase.com",
    "mongodb.com", "postgresql.org", "mysql.com", "mozilla.org",
    "w3schools.com", "reactjs.org", "react.dev", "vuejs.org", "angular.io",
    "nodejs.org", "python.org", "leetcode.com", "hackerrank.com",
    "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
    "arxiv.org", "ieee.org", "acm.org",
    "flipkart.com", "myntra.com", "snapdeal.com", "paytm.com", "phonepe.com",
    "gpay.com", "razorpay.com", "visa.com", "mastercard.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com", "citibank.com",
    "hsbc.com", "barclays.co.uk", "hdfcbank.com", "icicibank.com",
    "sbi.co.in", "axisbank.com", "kotak.com",
    "steampowered.com", "epicgames.com", "imdb.com", "goodreads.com",
    "icloud.com", "protonmail.com", "proton.me", "tutanota.com", "tuta.com",
    "godaddy.com", "namecheap.com", "bluehost.com",
  ];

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

  const SHARED_HOSTING_SUFFIXES = [
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "onrender.com", "herokuapp.com", "web.app",
    "firebaseapp.com", "appspot.com", "azurewebsites.net",
    "s3.amazonaws.com", "glitch.me", "replit.app", "surge.sh", "fly.dev",
  ];

  const SUSPICIOUS_TLDS = new Set([
    "fake", "phish", "xyz", "tk", "ml", "ga", "cf", "gq",
    "top", "click", "loan", "work", "date", "racing", "download",
    "stream", "gdn", "bid", "win", "men", "accountant", "zip",
    "mov", "sbs", "cfd", "cyou", "icu", "monster",
  ]);

  const SHORTENER_DOMAINS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "rebrand.ly",
    "cutt.ly", "shorturl.at", "ow.ly", "rb.gy", "v.gd",
  ]);

  const BRANDS = [
    "paypal", "ebay", "amazon", "apple", "microsoft", "google",
    "facebook", "instagram", "netflix", "chase", "wellsfargo",
    "citibank", "hsbc", "barclays", "twitter", "whatsapp", "youtube",
    "linkedin", "dropbox", "spotify", "discord", "telegram", "zoom",
    "coinbase", "binance", "metamask", "stripe", "steam", "roblox",
    "paytm", "phonepe", "razorpay", "hdfcbank", "icicibank",
  ];

  const EDIT_DISTANCE_BRANDS = [
    "paypal", "google", "amazon", "microsoft", "facebook", "instagram",
    "netflix", "linkedin", "dropbox", "whatsapp", "telegram", "wellsfargo",
    "citibank", "barclays", "spotify", "discord", "twitter", "youtube",
    "coinbase", "binance", "metamask", "razorpay", "hdfcbank", "icicibank",
  ];

  const NON_TYPO_WORDS = new Set(["goggle", "goggles", "boggle", "stear"]);

  const TYPOSQUAT_MAP = {
    paypal:    ["paypa1", "paypai", "paypa-l", "paypall", "payp4l", "papyal"],
    google:    ["g00gle", "go0gle", "googie", "g0ogle", "gooogle", "g00g1e", "gogle"],
    amazon:    ["arnazon", "amaz0n", "amazom", "amzon", "amazoon", "anazon"],
    microsoft: ["rn1crosoft", "rnicrosoft", "micros0ft", "microsofl", "microsofft", "mlcrosoft"],
    apple:     ["app1e", "appie", "appl3", "aple"],
    facebook:  ["faceb00k", "faceb0ok", "facebok", "faceboook", "facbook"],
    netflix:   ["netfl1x", "netfiix", "netfllx", "netf1ix", "netfix"],
    ebay:      ["ebay1", "3bay", "ebayy", "eb4y"],
    instagram: ["1nstagram", "instagran", "instagramm", "lnstagram", "instagrarn"],
    twitter:   ["tw1tter", "twltter", "twitterr", "twiter"],
    linkedin:  ["linkedln", "1inkedin", "linkdin", "linked1n"],
    whatsapp:  ["whatsap", "whatsaap", "vvhatsapp", "whats4pp"],
    discord:   ["d1scord", "dlscord", "discrod", "disc0rd"],
    spotify:   ["sp0tify", "spot1fy", "spotfy"],
    coinbase:  ["c0inbase", "co1nbase", "coinbas"],
    binance:   ["b1nance", "blnance", "binanc"],
  };

  const HOST_PHISHING_KEYWORDS = [
    "verify", "verification", "validate", "confirm",
    "secure", "security", "signin", "sign-in", "login", "log-in",
    "password", "credential", "billing", "suspend", "suspended",
    "locked", "unlock", "alert", "urgent", "immediately",
    "expire", "expired", "webscr", "dispatch", "recovery",
    "recover", "wallet", "kyc", "otp", "wellsfargo", "citibank",
  ];

  const PATH_PHISHING_KEYWORDS = [
    "verify", "verification", "validate", "confirm",
    "signin", "sign-in", "login", "log-in", "password",
    "credential", "billing", "suspend", "suspended",
    "locked", "unlock", "urgent", "expire", "expired",
    "webscr", "reset-password", "update-account", "wallet",
  ];

  const DOMAIN_COMPOUND_KEYWORDS = new Set([
    "login", "signin", "verify", "secure", "security", "account",
    "update", "billing", "support", "wallet", "reset", "auth",
    "recover", "recovery", "confirm", "unlock", "suspend", "alert",
    "password", "credential", "portal", "helpdesk", "id",
  ]);

  const DOMAIN_SUBSTRING_KEYWORDS = [
    "login", "signin", "verify", "secure", "account",
    "billing", "unlock", "suspend",
  ];

  function tokenize(text) {
    return (text || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  }

  function parseIPv4(host) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (!m) return null;
    const octets = m.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return null;
    return octets;
  }

  function isIPv6(host) {
    const h = (host || "").replace(/^\[|\]$/g, "");
    return h.includes(":") && /^[0-9a-fA-F:]+$/.test(h);
  }

  function isLoopbackHost(hostname) {
    const h = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
    if (h === "localhost" || h.endsWith(".localhost") || h === "::1") return true;
    const v4 = parseIPv4(h);
    return !!(v4 && v4[0] === 127);
  }

  function isPrivateIp(hostname) {
    const h = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
    const v4 = parseIPv4(h);
    if (v4) {
      if (v4[0] === 10) return true;
      if (v4[0] === 172 && v4[1] >= 16 && v4[1] <= 31) return true;
      if (v4[0] === 192 && v4[1] === 168) return true;
      if (v4[0] === 169 && v4[1] === 254) return true;
      return false;
    }
    if (isIPv6(h)) {
      const low = h.toLowerCase();
      return low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd");
    }
    return false;
  }

  function isIpLiteral(hostname) {
    const h = (hostname || "").replace(/^\[|\]$/g, "");
    return parseIPv4(h) !== null || isIPv6(h);
  }

  function isInternalUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return true;
    return !/^https?:\/\//i.test(rawUrl.trim());
  }

  function isShortenerUrl(rawUrl) {
    try {
      const host = new URL(rawUrl).hostname.toLowerCase().replace(/^www\./, "");
      return SHORTENER_DOMAINS.has(host);
    } catch (_) {
      return false;
    }
  }

  function hasNonAsciiHomograph(hostname) {
    return /[^\x00-\x7f]/.test(hostname || "");
  }

  function extractDomainParts(hostname) {
    const h = (hostname || "").toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
    if (!h || isIpLiteral(h)) return { subdomain: "", domain: h, suffix: "" };

    const labels = h.split(".").filter(Boolean);
    if (labels.length <= 1) return { subdomain: "", domain: h, suffix: "" };

    for (const hosting of SHARED_HOSTING_SUFFIXES) {
      if (h === hosting) {
        const parts = hosting.split(".");
        return { subdomain: "", domain: parts[0], suffix: parts.slice(1).join(".") };
      }
      if (h.endsWith("." + hosting)) {
        const prefix = h.slice(0, -(hosting.length + 1));
        const pLabels = prefix.split(".").filter(Boolean);
        if (!pLabels.length) return { subdomain: "", domain: hosting, suffix: "" };
        return {
          subdomain: pLabels.slice(0, -1).join("."),
          domain: pLabels[pLabels.length - 1],
          suffix: hosting,
        };
      }
    }

    const last2 = labels.slice(-2).join(".");
    if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(last2)) {
      return {
        subdomain: labels.slice(0, -3).join("."),
        domain: labels[labels.length - 3],
        suffix: last2,
      };
    }

    return {
      subdomain: labels.slice(0, -2).join("."),
      domain: labels[labels.length - 2],
      suffix: labels[labels.length - 1],
    };
  }

  function getRootDomain(hostname) {
    const { domain, suffix } = extractDomainParts(hostname);
    return domain && suffix ? `${domain}.${suffix}` : (hostname || "").toLowerCase();
  }

  function isSafeDomain(urlOrHostname) {
    let hostname = urlOrHostname || "";
    try {
      if (hostname.includes("://")) hostname = new URL(hostname).hostname;
    } catch (_) {
      return false;
    }
    const h = hostname.toLowerCase().replace(/\.+$/, "");
    if (!h) return false;
    return SAFE_DOMAINS.some((d) => h === d || h.endsWith("." + d));
  }

  function normalizeConfusables(s) {
    return (s || "")
      .toLowerCase()
      .replace(/rn/g, "m")
      .replace(/vv/g, "w")
      .replace(/0/g, "o")
      .replace(/[1i|]/g, "l")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/8/g, "b");
  }

  function isDamerauDistOne(a, b) {
    if (a === b) return false;
    let s1 = a;
    let s2 = b;
    if (Math.abs(s1.length - s2.length) > 1) return false;
    if (s1.length === s2.length) {
      const diffs = [];
      for (let i = 0; i < s1.length; i++) {
        if (s1[i] !== s2[i]) diffs.push(i);
      }
      if (diffs.length === 1) return true;
      if (diffs.length === 2 && diffs[1] === diffs[0] + 1) {
        const [i, j] = diffs;
        return s1[i] === s2[j] && s1[j] === s2[i];
      }
      return false;
    }
    if (s1.length > s2.length) {
      const tmp = s1;
      s1 = s2;
      s2 = tmp;
    }
    let i = 0;
    let j = 0;
    let skipped = false;
    while (i < s1.length && j < s2.length) {
      if (s1[i] === s2[j]) {
        i++;
        j++;
      } else if (!skipped) {
        skipped = true;
        j++;
      } else {
        return false;
      }
    }
    return true;
  }

  function isTyposquat(domain) {
    const d = (domain || "").toLowerCase();
    if (!d || BRANDS.includes(d) || NON_TYPO_WORDS.has(d)) return null;
    for (const [brand, typos] of Object.entries(TYPOSQUAT_MAP)) {
      if (typos.includes(d)) return brand;
    }
    const normD = normalizeConfusables(d);
    for (const brand of BRANDS) {
      if (brand.length >= 5 && normD === normalizeConfusables(brand) && d !== brand) {
        return brand;
      }
    }
    for (const brand of EDIT_DISTANCE_BRANDS) {
      if (isDamerauDistOne(d, brand)) return brand;
    }
    return null;
  }

  function findBrandInSubdomain(subdomain, domain) {
    const subTokens = new Set(tokenize(subdomain));
    const domTokens = new Set(tokenize(domain));
    for (const brand of BRANDS) {
      if (subTokens.has(brand) && domain !== brand && !domTokens.has(brand)) {
        return brand;
      }
    }
    return null;
  }

  function findFakeDomainEmbed(subdomain) {
    const subLower = (subdomain || "").toLowerCase();
    for (const brand of BRANDS) {
      for (const tld of [".com", ".net", ".org", ".co"]) {
        if (subLower.includes(brand + tld)) {
          return `${brand}${tld} in subdomain`;
        }
      }
    }
    return null;
  }

  function findBrandInDomain(domain) {
    const d = (domain || "").toLowerCase();
    if (!d || BRANDS.includes(d)) return null;
    const domTokens = tokenize(d);
    if (domTokens.length >= 2) {
      for (const brand of BRANDS) {
        if (domTokens.includes(brand)) {
          const others = domTokens.filter((t) => t !== brand);
          if (others.some((t) => DOMAIN_COMPOUND_KEYWORDS.has(t))) {
            return brand;
          }
        }
      }
    }
    for (const brand of BRANDS) {
      if (brand.length >= 5 && (d.startsWith(brand) || d.endsWith(brand)) && d !== brand) {
        const remainder = d.replace(brand, "").replace(/^-+|-+$/g, "");
        if (
          DOMAIN_COMPOUND_KEYWORDS.has(remainder) ||
          DOMAIN_SUBSTRING_KEYWORDS.some((kw) => remainder.includes(kw))
        ) {
          return brand;
        }
      }
    }
    return null;
  }

  function normalizeUrl(rawUrl) {
    const u = (typeof rawUrl === "string" ? rawUrl : "").trim();
    if (!u) return { url: null, error: "Empty URL" };
    if (u.length > 2048) return { url: null, error: "URL too long" };
    if (u.includes("://")) {
      const scheme = u.split("://", 1)[0].toLowerCase();
      if (scheme !== "http" && scheme !== "https") {
        return { url: null, error: `Unsupported URL scheme (${scheme})` };
      }
      return { url: u, error: null };
    }
    const colonIdx = u.indexOf(":");
    const slashIdx = u.indexOf("/");
    if (colonIdx !== -1 && (slashIdx === -1 || colonIdx < slashIdx)) {
      const prefix = u.slice(0, colonIdx).toLowerCase();
      if (/^[a-z]+$/.test(prefix)) {
        return { url: null, error: `Unsupported URL scheme (${prefix})` };
      }
    }
    return { url: "http://" + u, error: null };
  }

  function buildFeatures(rawUrl, scheme, signals, probability, isPhishing) {
    return {
      "URL Length": rawUrl.length,
      "Uses HTTPS": scheme === "https" ? "Yes" : "No",
      "IP Address as Host": signals.ip || "No",
      "Has @ Symbol": signals.at || "No",
      "Punycode / IDN": signals.punycode || "No",
      "Suspicious TLD": signals.tld || "No",
      "Brand Spoofing": signals.brand || "None",
      "Fake Domain Embed": signals.embed || "None",
      "Typosquatting": signals.typo || "None",
      "Threat Feed Match": signals.feed || "No",
      "Hyphens in Domain": signals.hyphens || "0",
      "Subdomain Depth": signals.subDepth || "0",
      "Encoded Chars (%xx)": signals.encoded || "0",
      "Phishing Keywords": signals.keywords || "None",
      "Domain Age": signals.domainAge || "Unknown",
      "Risk Score": `${probability}/100`,
      "Verdict": isPhishing ? "PHISHING" : "LEGITIMATE",
    };
  }

  function quickLocalCheck(rawUrl) {
    const raw = typeof rawUrl === "string" ? rawUrl.trim() : "";
    const { url: normalized, error } = normalizeUrl(raw);
    if (error || !normalized) {
      const reason = error || "Invalid URL";
      return {
        isPhishing: true,
        prediction: "phishing",
        probability: 90,
        rawScore: 90,
        reason,
        reasons: [reason],
        breakdown: [{ signal: "Invalid URL", detail: reason, points: 90, severity: "high" }],
        features: buildFeatures(raw, "", {}, 90, true),
        isShortener: false,
      };
    }

    let parsed;
    try {
      parsed = new URL(normalized);
    } catch (_) {
      return {
        isPhishing: true,
        prediction: "phishing",
        probability: 90,
        rawScore: 90,
        reason: "Malformed URL",
        reasons: ["Malformed URL"],
        breakdown: [{ signal: "Malformed URL", detail: "Unable to parse URL", points: 90, severity: "high" }],
        features: buildFeatures(raw, "", {}, 90, true),
        isShortener: false,
      };
    }

    const scheme = parsed.protocol.replace(":", "").toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const rawAfterScheme = normalized.slice(normalized.indexOf("://") + 3);
    const rawAuthority = rawAfterScheme.split(/[/?#]/, 1)[0];
    const hasAtInAuthority = rawAuthority.includes("@") || Boolean(parsed.username);
    const pathAndQuery = `${parsed.pathname || ""} ${parsed.search || ""}`.toLowerCase();
    const shortener = isShortenerUrl(normalized);

    if (isLoopbackHost(hostname)) {
      return {
        isPhishing: false,
        prediction: "legitimate",
        probability: 0,
        rawScore: 0,
        reason: "Local development host — no threats detected",
        reasons: ["Local development host — no threats detected"],
        breakdown: [],
        features: buildFeatures(raw, scheme, {}, 0, false),
        isShortener: false,
      };
    }

    if (isSafeDomain(hostname)) {
      return {
        isPhishing: false,
        prediction: "legitimate",
        probability: 0,
        rawScore: 0,
        reason: "Trusted domain — no threats detected",
        reasons: ["Trusted domain — no threats detected"],
        breakdown: [],
        features: buildFeatures(raw, scheme, {}, 0, false),
        isShortener: false,
      };
    }

    const { subdomain, domain, suffix } = extractDomainParts(hostname);
    const ipLiteral = isIpLiteral(hostname);
    const rawHostOnly = rawAuthority.split("@").pop().split(":")[0].replace(/^\[|\]$/g, "");

    let score = 0;
    const reasons = [];
    const signals = {};
    const breakdown = [];
    const keywordHits = [];

    function add(points, signal, detail, severity = "medium") {
      score += points;
      if (detail) reasons.push(detail);
      breakdown.push({ signal, detail: detail || signal, points, severity });
    }

    if (ipLiteral) {
      if (isPrivateIp(hostname)) {
        signals.ip = "Yes (Private IP)";
        add(35, "IP Address as Host", "Uses a private IP address instead of a domain name", "medium");
      } else {
        signals.ip = "Yes";
        add(55, "IP Address as Host", "Uses a public IP address instead of a domain name", "high");
      }
    }

    if (!ipLiteral && SUSPICIOUS_TLDS.has(suffix)) {
      signals.tld = `.${suffix}`;
      add(35, "Suspicious TLD", `Suspicious domain extension (.${suffix})`, "medium");
    }

    const brandSub = !ipLiteral ? findBrandInSubdomain(subdomain, domain) : null;
    const brandDom = !ipLiteral ? findBrandInDomain(domain) : null;
    if (brandSub) {
      signals.brand = brandSub;
      add(45, "Brand Spoofing", `Brand '${brandSub}' used in subdomain to spoof real site`, "high");
    } else if (brandDom) {
      signals.brand = brandDom;
      add(55, "Brand Spoofing", `Brand '${brandDom}' impersonated inside domain '${domain}'`, "high");
    }

    const fakeEmbed = !ipLiteral ? findFakeDomainEmbed(subdomain) : null;
    if (fakeEmbed) {
      signals.embed = fakeEmbed;
      add(50, "Fake Domain Embed", `Fake domain '${fakeEmbed}' detected`, "high");
    }

    const typoBrand = !ipLiteral ? isTyposquat(domain) : null;
    if (typoBrand) {
      signals.typo = `Looks like '${typoBrand}'`;
      add(55, "Typosquatting", `Domain '${domain}' looks like a typo of '${typoBrand}' (typosquatting)`, "high");
    }

    if (hostname.replace(/^\[|\]$/g, "").split(".").some((lbl) => lbl.startsWith("xn--"))) {
      signals.punycode = "Yes (Punycode)";
      add(35, "Punycode / IDN", "Contains punycode (xn--) domain label — possible lookalike attack", "medium");
    } else if (hasNonAsciiHomograph(rawHostOnly)) {
      signals.punycode = "Yes (Unicode IDN)";
      add(35, "Punycode / IDN", "Contains non-ASCII Unicode characters in domain — possible homograph attack", "medium");
    }

    const hostLower = `${subdomain}.${domain}`.toLowerCase();
    const hostTokens = new Set(tokenize(hostLower));
    const pathTokens = new Set(tokenize(pathAndQuery));
    const hostKwHits = HOST_PHISHING_KEYWORDS.filter(
      (kw) => hostTokens.has(kw) || (kw.length >= 6 && hostLower.includes(kw))
    );
    const pathKwHits = PATH_PHISHING_KEYWORDS.filter(
      (kw) => (pathTokens.has(kw) || (kw.includes("-") && pathAndQuery.includes(kw))) && !hostKwHits.includes(kw)
    );
    if (hostKwHits.length) {
      keywordHits.push(...hostKwHits);
      add(
        Math.min(20 + (hostKwHits.length - 1) * 10, 40),
        "Domain Keywords",
        `Phishing keywords in domain: ${hostKwHits.slice(0, 4).join(", ")}`,
        "medium"
      );
    }
    if (pathKwHits.length) {
      keywordHits.push(...pathKwHits);
      add(
        Math.min(15 + (pathKwHits.length - 1) * 5, 25),
        "Path Keywords",
        `Suspicious keywords in path: ${pathKwHits.slice(0, 4).join(", ")}`,
        "low"
      );
    }
    if (keywordHits.length) {
      signals.keywords = [...new Set(keywordHits)].join(", ").slice(0, 80);
    }

    if (hasAtInAuthority) {
      signals.at = "Yes";
      add(55, "Has @ Symbol", "URL authority contains '@' symbol (browser obfuscation trick)", "high");
    }

    const hyphenCount = !ipLiteral ? (`${domain}${subdomain}`.match(/-/g) || []).length : 0;
    signals.hyphens = String(hyphenCount);
    if (hyphenCount >= 4) {
      add(25, "Hyphens in Domain", `Domain has ${hyphenCount} hyphens (common in phishing)`, "medium");
    } else if (hyphenCount >= 3) {
      add(18, "Hyphens in Domain", `Domain has ${hyphenCount} hyphens (common in phishing)`, "low");
    } else if (hyphenCount >= 2) {
      add(10, "Hyphens in Domain", `Domain has ${hyphenCount} hyphens`, "low");
    }

    const subParts = !ipLiteral ? subdomain.split(".").filter(Boolean) : [];
    signals.subDepth = String(subParts.length);
    if (subParts.length >= 4) {
      add(20, "Subdomain Depth", `Excessive subdomains (${subParts.length}) used to hide real domain`, "medium");
    } else if (subParts.length >= 3) {
      add(10, "Subdomain Depth", `${subParts.length} subdomain levels detected`, "low");
    }

    if (raw.length > 300) {
      add(15, "URL Length", `Unusually long URL (${raw.length} chars)`, "low");
    } else if (raw.length > 200) {
      add(8, "URL Length", `Long URL (${raw.length} chars)`, "low");
    }

    const hexCount = (raw.match(/%[0-9a-fA-F]{2}/g) || []).length;
    signals.encoded = String(hexCount);
    if (hexCount > 15) {
      add(15, "Encoded Chars (%xx)", `Many encoded characters (${hexCount}) hiding real content`, "low");
    } else if (hexCount > 8) {
      add(8, "Encoded Chars (%xx)", `${hexCount} percent-encoded characters`, "low");
    }

    if (scheme !== "https") {
      add(8, "Uses HTTPS", "Not using HTTPS (insecure connection)", "low");
    }

    if (!ipLiteral && domain && /^\d+$/.test(domain)) {
      add(25, "Numeric Domain", "Domain is purely numeric", "medium");
    }

    const probability = Math.min(score, 100);
    const isPhishing = score >= PHISHING_THRESHOLD;
    if (!reasons.length) reasons.push("No suspicious patterns detected");
    breakdown.sort((a, b) => b.points - a.points);

    return {
      isPhishing,
      prediction: isPhishing ? "phishing" : "legitimate",
      probability,
      rawScore: score,
      reason: reasons.slice(0, 3).join("; "),
      reasons,
      breakdown,
      features: buildFeatures(raw, scheme, signals, probability, isPhishing),
      isShortener: shortener,
    };
  }

  function getApiBaseUrls(customUrl) {
    const urls = [];
    const trimmed = (customUrl || "").trim().replace(/\/+$/, "");
    if (trimmed && /^https?:\/\//i.test(trimmed)) urls.push(trimmed);
    if (!urls.includes(DEFAULT_BACKEND_URL)) urls.push(DEFAULT_BACKEND_URL);
    if (!urls.includes("http://127.0.0.1:5000")) urls.push("http://127.0.0.1:5000");
    if (!urls.includes("http://localhost:5000")) urls.push("http://localhost:5000");
    return urls;
  }

  const exported = {
    DEFAULT_BACKEND_URL,
    DEFAULT_SETTINGS,
    PHISHING_THRESHOLD,
    SAFE_DOMAINS,
    SUSPICIOUS_TLDS,
    SHORTENER_DOMAINS,
    BRANDS,
    extractDomainParts,
    getRootDomain,
    isSafeDomain,
    isShortenerUrl,
    isLoopbackHost,
    isInternalUrl,
    isTyposquat,
    normalizeUrl,
    quickLocalCheck,
    getApiBaseUrls,
  };

  global.PhishGuardDetector = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})(typeof self !== "undefined" ? self : this);
