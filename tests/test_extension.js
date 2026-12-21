"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const EXT_DIR = path.join(ROOT, "extension");
const detector = require(path.join(EXT_DIR, "local_detector.js"));

const PHISHING_CASES = [
  "http://paypal-verify.tk",
  "http://192.168.1.1/login",
  "http://185.220.101.4/update",
  "https://secure-bank-login.xyz",
  "https://paypal.com.attacker.net/verify",
  "https://paypa1.com/login",
  "https://paypa1.com",
  "https://paypal-verify-account.fake",
  "https://paypal-verify.com",
  "https://paypal-verify-login.com",
  "https://apple-id-support.com",
  "https://amazon-billing.net/confirm",
  "https://paypallogin.com",
  "https://googleverify.org",
  "https://paypal-verify.vercel.app",
  "https://login.paypal.com.evil.netlify.app",
  "https://amazon-security.github.io/login",
  "https://g00g1e.com/signin",
  "https://rnicrosoft.com",
  "https://amaz0n.com",
  "https://faceb00k.com/login",
  "https://netfl1x.com",
  "https://d1scord.com",
  "https://payapl.com",
  "https://gooogle.com",
  "https://paypal.com@evil.com/login",
  "https://@evil.com/verify",
  "http://account-verify.ml",
  "https://wallet-restore.gq/seed",
  "https://metamask-recovery.top/unlock",
  "https://xn--pypal-4ve.com/login",
  "javascript:alert(1)",
  "data:text/html,<script>alert(1)</script>",
  "https://apple.security-check.biz",
  "paypal-verify-account.fake",
  "paypa1.com/login",
];

const LEGITIMATE_CASES = [
  "https://www.google.com",
  "https://www.netflix.com",
  "https://github.com/sujan7989/phishing-extension",
  "https://ilovepdf.com",
  "https://developer.mozilla.org/en-US/docs/Web",
  "https://accounts.google.com/signin",
  "https://www.amazon.co.uk/dp/B09G9FPHY6",
  "https://www.google.co.in/search?q=phishguard",
  "https://www.paypal.co.uk/myaccount",
  "http://localhost:3000",
  "http://127.0.0.1:5000/health",
  "http://[::1]:8080/app",
  "http://192.168.1.1/",
  "https://www.youtube.com/@mkbhd",
  "https://medium.com/@sujan/writing-about-security",
  "https://example.com/profile?email=user@example.com",
  "https://myportfolio.tech",
  "https://coolstartup.online",
  "https://myshop.store",
  "https://notes.site",
  "https://stream.live",
  "https://indiegame.fun",
  "https://awesome-app.vercel.app",
  "https://phishing-extension-tib4.onrender.com/health",
  "https://www.apply.com",
  "https://www.pineapple-recipes.org",
  "https://www.purchase-orders.example.com",
  "https://www.foodbank.org",
  "https://www.goggle.com",
  "https://auth.mycompany.org/oauth2/authorize?client_id=abc123&redirect_uri=https%3A%2F%2Fapp.mycompany.org%2Fcallback&response_type=code&scope=openid%20profile%20email%20offline_access&state=xyz987654321&nonce=1234567890abcdef&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789&code_challenge_method=S256",
  "https://docs.example.org/security/password-validation",
  "https://secure-login.mycompany.org/",
  "http://example.com",
  "https://news.ycombinator.com",
];

test("detects all phishing test URLs", () => {
  const missed = [];
  for (const url of PHISHING_CASES) {
    const res = detector.quickLocalCheck(url);
    if (!res.isPhishing) missed.push({ url, probability: res.probability, reason: res.reason });
  }
  assert.deepEqual(missed, []);
});

test("allows all legitimate test URLs with zero false positives", () => {
  const fps = [];
  for (const url of LEGITIMATE_CASES) {
    const res = detector.quickLocalCheck(url);
    if (res.isPhishing) fps.push({ url, probability: res.probability, reason: res.reason });
  }
  assert.deepEqual(fps, []);
});

test("manifest.json is valid MV3 with hardened permissions and existing assets", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("alarms"));
  assert.ok(manifest.permissions.includes("contextMenus"));
  assert.ok(manifest.permissions.includes("webNavigation"));
  assert.ok(!manifest.host_permissions.includes("<all_urls>"));
  assert.equal(manifest.web_accessible_resources, undefined);

  const checkExists = (rel) => assert.ok(fs.existsSync(path.join(EXT_DIR, rel)), `Missing: ${rel}`);
  checkExists(manifest.background.service_worker);
  checkExists(manifest.action.default_popup);
  checkExists(manifest.options_ui.page);
  manifest.content_scripts.forEach((cs) => cs.js.forEach(checkExists));

  for (const [sz, rel] of Object.entries(manifest.icons)) {
    const full = path.join(EXT_DIR, rel);
    checkExists(rel);
    const buf = fs.readFileSync(full);
    assert.equal(buf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", `Not PNG: ${rel}`);
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assert.equal(width, Number(sz), `${rel} width mismatch`);
    assert.equal(height, Number(sz), `${rel} height mismatch`);
    assert.ok(buf.length < 32768, `${rel} too large (${buf.length} bytes)`);
  }
});

test("all extension JS files pass syntax check and avoid innerHTML sinks", () => {
  const jsFiles = [
    "local_detector.js",
    "background.js",
    "content.js",
    "popup.js",
    "simple_warning.js",
    "details.js",
    "dashboard.js",
  ];
  for (const file of jsFiles) {
    const full = path.join(EXT_DIR, file);
    execFileSync(process.execPath, ["--check", full]);
    const src = fs.readFileSync(full, "utf8");
    assert.ok(!/\.innerHTML\s*=/.test(src), `Unsafe innerHTML assignment found in ${file}`);
    assert.ok(!/\.outerHTML\s*=/.test(src), `Unsafe outerHTML assignment found in ${file}`);
    assert.ok(!/\balert\s*\(/.test(src), `Blocking alert() found in ${file}`);
    assert.ok(!/\bconfirm\s*\(/.test(src), `Blocking confirm() found in ${file}`);
  }
});

test("breakdown score attribution sums to rawScore and detects homographs/shorteners", () => {
  const res = detector.quickLocalCheck("http://paypal-verify.tk/login");
  assert.equal(res.isPhishing, true);
  assert.equal(res.probability, Math.min(res.rawScore, 100));
  const sum = res.breakdown.reduce((acc, b) => acc + b.points, 0);
  assert.equal(sum, res.rawScore);

  const homo = detector.quickLocalCheck("https://p\u0430ypal.com/login");
  assert.ok(homo.features["Punycode / IDN"].startsWith("Yes"));
  assert.equal(detector.isShortenerUrl("https://bit.ly/demo"), true);
  assert.equal(detector.isShortenerUrl("https://github.com/sujan7989"), false);
});

test("HTML pages have no duplicate style attributes and valid script refs", () => {
  const htmlFiles = ["popup.html", "simple_warning.html", "details.html", "dashboard.html"];
  for (const file of htmlFiles) {
    const html = fs.readFileSync(path.join(EXT_DIR, file), "utf8");
    assert.ok(!/<[^>]*\sstyle="[^"]*"[^>]*\sstyle="[^"]*"/i.test(html), `Duplicate style attribute in ${file}`);
    for (const m of html.matchAll(/<script[^>]+src="([^"]+)"/gi)) {
      assert.ok(fs.existsSync(path.join(EXT_DIR, m[1])), `Missing script ${m[1]} referenced by ${file}`);
    }
  }
});

test("getApiBaseUrls prioritizes custom URL and includes fallbacks", () => {
  const urls = detector.getApiBaseUrls("https://my-api.example.com/");
  assert.equal(urls[0], "https://my-api.example.com");
  assert.ok(urls.includes("https://phishing-extension-tib4.onrender.com"));
  assert.ok(urls.includes("http://127.0.0.1:5000"));
  assert.ok(urls.includes("http://localhost:5000"));
});

test("content.js detects credential-theft spoofing without false positives", () => {
  const vm = require("node:vm");
  const code = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");

  function runContentCase({ href, title = "", forms = [], scripts = [], iframes = [], anchors = [], hasPw = false }) {
    let sent = null;
    const ctx = {
      URL,
      RegExp,
      Set,
      Object,
      Math,
      Number,
      String,
      Boolean,
      location: new URL(href),
      window: {
        getComputedStyle: (el) => el.style || { display: "block", visibility: "visible", opacity: "1", width: "100px", height: "100px" },
      },
      document: {
        title,
        querySelectorAll: (sel) => {
          if (sel === "input[type='password']") return hasPw ? [{}] : [];
          if (sel === "form") return forms;
          if (sel === "iframe") return iframes;
          if (sel === "script[src]") return scripts;
          if (sel === "a[href]") return anchors;
          return [];
        },
      },
      chrome: {
        runtime: {
          id: "test-extension-id",
          sendMessage: (msg) => {
            sent = msg;
            return Promise.resolve();
          },
        },
      },
    };
    vm.runInNewContext(code, ctx);
    return sent;
  }

  // Legitimate multi-part TLD + /desktop/ substring in script path
  const amazonRes = runContentCase({
    href: "https://www.amazon.co.uk/dp/123",
    title: "Amazon.co.uk: Books",
    scripts: [{ getAttribute: () => "https://cdn.example.com/desktop/app.js" }],
  });
  assert.equal(amazonRes, null);

  // Legitimate generic "bank" in title
  const foodbankRes = runContentCase({
    href: "https://www.foodbank.org/",
    title: "Local Food Bank - Donate",
  });
  assert.equal(foodbankRes, null);

  // Legitimate same-org SSO subdomain form action
  const ssoRes = runContentCase({
    href: "https://accounts.google.com/signin",
    title: "Sign in - Google Accounts",
    forms: [{ getAttribute: () => "https://myaccount.google.com/submit", querySelector: () => ({}) }],
    hasPw: true,
  });
  assert.equal(ssoRes?.signals?.formActionMismatch, undefined);
  assert.equal(ssoRes?.signals?.titleSpoofing, undefined);
  assert.ok((ssoRes?.riskScore || 0) < 65);

  // Phishing page: clean domain with PayPal spoofed title + cross-domain password form + .tk script + data iframe
  const phishRes = runContentCase({
    href: "https://random-clean-host.net/index.html",
    title: "PayPal — Verify Your Account",
    forms: [{ getAttribute: () => "https://evil-collector.net/steal.php", querySelector: () => ({}) }],
    scripts: [{ getAttribute: () => "https://cdn.evil.tk/kit.js" }],
    iframes: [{ style: { display: "none", width: "0", height: "0" }, getAttribute: () => "data:text/html,x" }],
    hasPw: true,
  });
  assert.ok(phishRes, "Expected phishing content signals to be sent");
  assert.equal(phishRes.signals.hasPasswordField, true);
  assert.equal(phishRes.signals.formActionMismatch, "evil-collector.net");
  assert.equal(phishRes.signals.suspiciousScripts, 1);
  assert.equal(phishRes.signals.titleSpoofing, "paypal");
  assert.ok(phishRes.riskScore >= 65);

  // Anchor-text spoofing: displays paypal.com while linking to evil.xyz
  const spoofLink = { getAttribute: () => "http://evil-collector.xyz/login", textContent: "https://paypal.com/verify", style: {}, dataset: {} };
  const safeSubLink = { getAttribute: () => "https://accounts.google.com/signin", textContent: "https://google.com", style: {}, dataset: {} };
  const anchorRes = runContentCase({
    href: "https://newsletter.example.org/mail",
    title: "Newsletter",
    anchors: [spoofLink, safeSubLink],
  });
  assert.equal(anchorRes.signals.anchorMismatches, 1);
  assert.ok(spoofLink.style.outline.includes("dashed"));
  assert.equal(safeSubLink.style.outline, undefined);
});
