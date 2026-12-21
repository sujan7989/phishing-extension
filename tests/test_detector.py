"""Comprehensive unit tests for PhishGuard backend detector & API."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend import detector as det_mod
from backend.detector import (
    _resolve_public_host,
    detect_phishing,
    detect_phishing_detailed,
    get_root_domain,
    is_safe_domain,
    is_shortener_url,
    is_typosquat,
    normalize_url,
)

PHISHING_CASES = [
    # README & classic URL attacks
    "http://paypal-verify.tk",
    "http://192.168.1.1/login",
    "http://185.220.101.4/update",
    "https://secure-bank-login.xyz",
    "https://paypal.com.attacker.net/verify",
    "https://paypa1.com/login",
    "https://paypa1.com",
    "https://paypal-verify-account.fake",
    # Compound brand impersonation (previously bypassed!)
    "https://paypal-verify.com",
    "https://paypal-verify-login.com",
    "https://apple-id-support.com",
    "https://amazon-billing.net/confirm",
    "https://paypallogin.com",
    "https://googleverify.org",
    # Shared hosting abuse
    "https://paypal-verify.vercel.app",
    "https://login.paypal.com.evil.netlify.app",
    "https://amazon-security.github.io/login",
    # Typosquatting & confusables
    "https://g00g1e.com/signin",
    "https://rnicrosoft.com",
    "https://amaz0n.com",
    "https://faceb00k.com/login",
    "https://netfl1x.com",
    "https://d1scord.com",
    "https://payapl.com",
    "https://gooogle.com",
    # @ obfuscation in authority
    "https://paypal.com@evil.com/login",
    "https://@evil.com/verify",
    # Suspicious TLDs + phishing signals
    "http://account-verify.ml",
    "https://wallet-restore.gq/seed",
    "http://secure-update.cf",
    "https://billing-confirm.ga",
    "https://metamask-recovery.top/unlock",
    "https://coinbase-verify.click",
    # Punycode + keyword
    "https://xn--pypal-4ve.com/login",
    # Invalid / dangerous schemes
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    # Subdomain brand spoofing
    "https://apple.security-check.biz",
    "https://microsoft.account-portal.info/signin",
    # Bare domain without scheme
    "paypal-verify-account.fake",
    "paypa1.com/login",
    # Excessive length / encoding / oversized URL
    "http://" + "a" * 2050 + ".com",
]

LEGITIMATE_CASES = [
    # Major safe sites
    "https://www.google.com",
    "https://www.netflix.com",
    "https://github.com/sujan7989/phishing-extension",
    "https://ilovepdf.com",
    "https://developer.mozilla.org/en-US/docs/Web",
    "https://mdn.mozilla.org/en-US/",
    "https://accounts.google.com/signin",
    "https://www.amazon.co.uk/dp/B09G9FPHY6",
    "https://www.google.co.in/search?q=phishguard",
    "https://www.paypal.co.uk/myaccount",
    # Local dev hosts
    "http://localhost:3000",
    "http://127.0.0.1:5000/health",
    "http://[::1]:8080/app",
    # Private router admin without auth phishing path
    "http://192.168.1.1/",
    # @ handles in path (previously false-positived!)
    "https://www.youtube.com/@mkbhd",
    "https://medium.com/@sujan/writing-about-security",
    "https://example.com/profile?email=user@example.com",
    # Mainstream non-abuse TLDs (previously false-positived in JS!)
    "https://myportfolio.tech",
    "https://coolstartup.online",
    "https://myshop.store",
    "https://notes.site",
    "https://stream.live",
    "https://indiegame.fun",
    "https://awesome-app.vercel.app",
    "https://phishing-extension-tib4.onrender.com/health",
    # Dictionary / benign words containing brand substrings
    "https://www.apply.com",
    "https://www.pineapple-recipes.org",
    "https://www.purchase-orders.example.com",
    "https://www.foodbank.org",
    "https://www.goggle.com",
    # Long legitimate OAuth / query URLs
    (
        "https://auth.mycompany.org/oauth2/authorize?"
        "client_id=abc123&redirect_uri=https%3A%2F%2Fapp.mycompany.org%2Fcallback"
        "&response_type=code&scope=openid%20profile%20email%20offline_access"
        "&state=xyz987654321&nonce=1234567890abcdef"
        "&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789"
        "&code_challenge_method=S256"
    ),
    # Docs/blog mentioning security keywords in path
    "https://docs.example.org/security/password-validation",
    "https://blog.example.org/how-to-verify-ssl-certificates",
    # Company's own login subdomain (no brand spoofing)
    "https://secure-login.mycompany.org/",
    # Plain HTTP generic example
    "http://example.com",
    "https://example.com/about",
    "https://news.ycombinator.com",
    "https://www.rust-lang.org",
]


class TestPhishGuardDetector(unittest.TestCase):
    def test_phishing_detection(self):
        failures = []
        for url in PHISHING_CASES:
            is_phish, prob, reasons, features = detect_phishing(url, include_domain_age=False)
            if not is_phish:
                failures.append((url, prob, reasons))
            self.assertEqual(features["Verdict"], "PHISHING" if is_phish else "LEGITIMATE")
        self.assertEqual(failures, [], f"Missed phishing URLs: {failures}")

    def test_legitimate_detection(self):
        failures = []
        for url in LEGITIMATE_CASES:
            is_phish, prob, reasons, features = detect_phishing(url, include_domain_age=False)
            if is_phish:
                failures.append((url, prob, reasons))
            self.assertEqual(features["Verdict"], "PHISHING" if is_phish else "LEGITIMATE")
        self.assertEqual(failures, [], f"False-positive legitimate URLs: {failures}")

    def test_root_domain_parsing(self):
        self.assertEqual(get_root_domain("www.amazon.co.uk"), "amazon.co.uk")
        self.assertEqual(get_root_domain("login.paypal.com.attacker.net"), "attacker.net")
        self.assertEqual(get_root_domain("paypal-verify.vercel.app"), "paypal-verify.vercel.app")
        self.assertEqual(get_root_domain("developer.mozilla.org"), "mozilla.org")

    def test_safe_domain_check(self):
        self.assertTrue(is_safe_domain("developer.mozilla.org"))
        self.assertTrue(is_safe_domain("accounts.google.com"))
        self.assertTrue(is_safe_domain("www.amazon.co.uk"))
        self.assertFalse(is_safe_domain("evil-google.com"))
        self.assertFalse(is_safe_domain("paypal-verify.vercel.app"))

    def test_typosquat_helper(self):
        self.assertEqual(is_typosquat("paypa1"), "paypal")
        self.assertEqual(is_typosquat("g00g1e"), "google")
        self.assertEqual(is_typosquat("rnicrosoft"), "microsoft")
        self.assertIsNone(is_typosquat("paypal"))
        self.assertIsNone(is_typosquat("goggle"))
        self.assertIsNone(is_typosquat("apply"))

    def test_normalize_url(self):
        self.assertEqual(normalize_url("example.com"), ("http://example.com", None))
        self.assertIsNone(normalize_url("")[0])
        self.assertIsNone(normalize_url("javascript:alert(1)")[0])
        self.assertIsNone(normalize_url("file:///etc/passwd")[0])

    def test_features_schema_complete(self):
        _, _, _, feats = detect_phishing("https://paypal.com.attacker.net/verify", include_domain_age=False)
        for key in (
            "URL Length", "Uses HTTPS", "IP Address as Host", "Has @ Symbol",
            "Punycode / IDN", "Suspicious TLD", "Brand Spoofing",
            "Fake Domain Embed", "Typosquatting", "Threat Feed Match",
            "Hyphens in Domain", "Subdomain Depth", "Encoded Chars (%xx)",
            "Phishing Keywords", "Domain Age", "Risk Score", "Verdict",
        ):
            self.assertIn(key, feats)

    def test_breakdown_attribution_sums_to_raw_score(self):
        res = detect_phishing_detailed("http://paypal-verify.tk/login", include_domain_age=False)
        self.assertTrue(res["is_phishing"])
        self.assertEqual(res["probability"], min(res["raw_score"], 100))
        self.assertEqual(sum(b["points"] for b in res["breakdown"]), res["raw_score"])
        pts = [b["points"] for b in res["breakdown"]]
        self.assertEqual(pts, sorted(pts, reverse=True))

    def test_unicode_homograph_and_shortener(self):
        # Cyrillic 'а' (U+0430) mimicking Latin 'a'
        res = detect_phishing_detailed("https://p\u0430ypal.com/login", include_domain_age=False)
        self.assertTrue(res["features"]["Punycode / IDN"].startswith("Yes"))
        self.assertTrue(is_shortener_url("https://bit.ly/abc123"))
        self.assertFalse(is_shortener_url("https://github.com/sujan7989"))

    def test_ssrf_guard_blocks_non_public_ips(self):
        for bad in ("127.0.0.1", "169.254.169.254", "192.168.1.1", "10.0.0.5", "::1"):
            with self.assertRaises(ValueError):
                _resolve_public_host(bad)

    def test_threat_feed_match(self):
        old = det_mod._feed_urls
        try:
            det_mod._feed_urls = {"clean-zero-day.example/steal"}
            res = detect_phishing_detailed(
                "https://clean-zero-day.example/steal",
                include_domain_age=False,
                check_feed=True,
            )
            self.assertTrue(res["is_phishing"])
            self.assertEqual(res["features"]["Threat Feed Match"], "Yes (OpenPhish)")
        finally:
            det_mod._feed_urls = old


try:
    import flask  # noqa: F401
    from backend.app_simple import app as flask_app
    HAS_FLASK = True
except ImportError:
    flask_app = None
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "Flask not installed in this Python environment")
class TestFlaskEndpoints(unittest.TestCase):
    def setUp(self):
        self.client = flask_app.test_client()

    def test_health(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["status"], "success")
        self.assertIn("version", body)

    def test_predict_phishing_and_legit(self):
        r1 = self.client.post("/predict", json={"url": "http://paypal-verify.tk"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["prediction"], "phishing")

        r2 = self.client.post("/predict", json={"url": "https://www.google.com"})
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json()["prediction"], "legitimate")

    def test_predict_validation(self):
        self.assertEqual(self.client.post("/predict", json={}).status_code, 400)
        self.assertEqual(self.client.post("/predict", json={"url": "javascript:alert(1)"}).status_code, 400)

    def test_cors_allows_extension_origin(self):
        resp = self.client.options(
            "/predict",
            headers={
                "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.headers.get("Access-Control-Allow-Origin"),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        )


if __name__ == "__main__":
    unittest.main()
