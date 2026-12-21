"""
PhishGuard Detection Engine — shared pure-Python heuristic scorer.
Works with tldextract when installed (production) and gracefully falls back
to a built-in multi-part public-suffix parser for offline/minimal environments.
"""

from collections import OrderedDict
from datetime import datetime, timezone
import ipaddress
import json
import re
import threading
import time
import urllib.request
from urllib.parse import urlparse

try:
    import tldextract
    _TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except Exception:
    _TLD_EXTRACT = None

# ─────────────────────────────────────────────
# KNOWN SAFE DOMAINS — never flag these
# Matched by exact hostname OR subdomain suffix (e.g. ".google.com")
# NOTE: Do NOT add shared user-content hosts (github.io, vercel.app,
# netlify.app, onrender.com, pages.dev, etc.) because attackers host there.
# ─────────────────────────────────────────────
SAFE_DOMAINS = {
    # Core tech & search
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
    # News & media
    "nytimes.com", "bbc.com", "bbc.co.uk", "cnn.com", "reuters.com",
    "theguardian.com", "ndtv.com", "timesofindia.com", "thehindu.com",
    "indiatimes.com", "hindustantimes.com", "indianexpress.com",
    "techcrunch.com", "theverge.com", "wired.com", "arstechnica.com",
    # Productivity & cloud
    "office.com", "live.com", "outlook.com", "hotmail.com", "gmail.com",
    "cloudflare.com", "cloudflare.net", "amazonaws.com", "azure.com",
    "heroku.com", "ilovepdf.com", "smallpdf.com", "canva.com", "figma.com",
    "notion.so", "notion.com", "linear.app", "trello.com", "slack.com",
    "slack-edge.com", "atlassian.com", "jira.com", "confluence.com",
    # Dev & learning
    "npmjs.com", "pypi.org", "docker.com", "vercel.com", "netlify.com",
    "digitalocean.com", "render.com", "railway.app", "fly.io", "supabase.com",
    "mongodb.com", "postgresql.org", "mysql.com", "mozilla.org",
    "w3schools.com", "reactjs.org", "react.dev", "vuejs.org", "angular.io",
    "nodejs.org", "python.org", "leetcode.com", "hackerrank.com",
    "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
    "arxiv.org", "ieee.org", "acm.org",
    # Shopping & finance
    "flipkart.com", "myntra.com", "snapdeal.com", "paytm.com", "phonepe.com",
    "gpay.com", "razorpay.com", "visa.com", "mastercard.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com", "citibank.com",
    "hsbc.com", "barclays.co.uk", "hdfcbank.com", "icicibank.com",
    "sbi.co.in", "axisbank.com", "kotak.com",
    # Gaming & entertainment
    "steampowered.com", "epicgames.com", "imdb.com", "goodreads.com",
    # Email & hosting
    "icloud.com", "protonmail.com", "proton.me", "tutanota.com", "tuta.com",
    "godaddy.com", "namecheap.com", "bluehost.com",
}

# Multi-label country/public suffixes for stdlib fallback parser
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.nz", "net.nz", "org.nz",
    "com.br", "net.br", "org.br",
    "com.mx", "co.za", "com.sg", "com.hk", "co.kr", "co.id",
    "com.tr", "com.ar", "co.th", "com.my", "com.ph", "com.vn",
    "com.pk", "com.ng", "com.eg", "eu.org",
}

# Shared hosting platforms — treat subdomain label immediately before these
# as the effective site domain so e.g. paypal-verify.vercel.app is inspected
# as domain="paypal-verify", suffix="vercel.app".
SHARED_HOSTING_SUFFIXES = {
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "onrender.com", "herokuapp.com", "web.app",
    "firebaseapp.com", "appspot.com", "azurewebsites.net",
    "s3.amazonaws.com", "glitch.me", "replit.app", "surge.sh", "fly.dev",
}

# High-abuse TLDs (excluded mainstream legitimate TLDs like .tech, .site,
# .online, .store, .live, .club, .fun, .vip, .space, .link, .app, .dev, .io)
SUSPICIOUS_TLDS = {
    "fake", "phish", "xyz", "tk", "ml", "ga", "cf", "gq",
    "top", "click", "loan", "work", "date", "racing", "download",
    "stream", "gdn", "bid", "win", "men", "accountant", "zip",
    "mov", "sbs", "cfd", "cyou", "icu", "monster",
}

# Distinctive brand names for spoofing detection (avoid generic words like "bank")
BRANDS = [
    "paypal", "ebay", "amazon", "apple", "microsoft", "google",
    "facebook", "instagram", "netflix", "chase", "wellsfargo",
    "citibank", "hsbc", "barclays", "twitter", "whatsapp", "youtube",
    "linkedin", "dropbox", "spotify", "discord", "telegram", "zoom",
    "coinbase", "binance", "metamask", "stripe", "steam", "roblox",
    "paytm", "phonepe", "razorpay", "hdfcbank", "icicibank",
]

# Brands safe for Damerau-Levenshtein edit-distance-1 typosquatting
# (all length >= 6 and distinctive enough to avoid common English collisions)
EDIT_DISTANCE_BRANDS = [
    "paypal", "google", "amazon", "microsoft", "facebook", "instagram",
    "netflix", "linkedin", "dropbox", "whatsapp", "telegram", "wellsfargo",
    "citibank", "barclays", "spotify", "discord", "twitter", "youtube",
    "coinbase", "binance", "metamask", "razorpay", "hdfcbank", "icicibank",
]

NON_TYPO_WORDS = {"goggle", "goggles", "boggle", "stear"}

# Explicit known typosquat variants
TYPOSQUAT_MAP = {
    "paypal":    ["paypa1", "paypai", "paypa-l", "paypall", "payp4l", "papyal"],
    "google":    ["g00gle", "go0gle", "googie", "g0ogle", "gooogle", "g00g1e", "gogle"],
    "amazon":    ["arnazon", "amaz0n", "amazom", "amzon", "amazoon", "anazon"],
    "microsoft": ["rn1crosoft", "rnicrosoft", "micros0ft", "microsofl", "microsofft", "mlcrosoft"],
    "apple":     ["app1e", "appie", "appl3", "aple"],
    "facebook":  ["faceb00k", "faceb0ok", "facebok", "faceboook", "facbook"],
    "netflix":   ["netfl1x", "netfiix", "netfllx", "netf1ix", "netfix"],
    "ebay":      ["ebay1", "3bay", "ebayy", "eb4y"],
    "instagram": ["1nstagram", "instagran", "instagramm", "lnstagram", "instagrarn"],
    "twitter":   ["tw1tter", "twltter", "twitterr", "twiter"],
    "linkedin":  ["linkedln", "1inkedin", "linkdin", "linked1n"],
    "whatsapp":  ["whatsap", "whatsaap", "vvhatsapp", "whats4pp"],
    "discord":   ["d1scord", "dlscord", "discrod", "disc0rd"],
    "spotify":   ["sp0tify", "spot1fy", "spotfy"],
    "coinbase":  ["c0inbase", "co1nbase", "coinbas"],
    "binance":   ["b1nance", "blnance", "binanc"],
}

# Keywords for hostname vs path/query scoring
HOST_PHISHING_KEYWORDS = [
    "verify", "verification", "validate", "confirm",
    "secure", "security", "signin", "sign-in", "login", "log-in",
    "password", "credential", "billing", "suspend", "suspended",
    "locked", "unlock", "alert", "urgent", "immediately",
    "expire", "expired", "webscr", "dispatch", "recovery",
    "recover", "wallet", "kyc", "otp", "wellsfargo", "citibank",
]

PATH_PHISHING_KEYWORDS = [
    "verify", "verification", "validate", "confirm",
    "signin", "sign-in", "login", "log-in", "password",
    "credential", "billing", "suspend", "suspended",
    "locked", "unlock", "urgent", "expire", "expired",
    "webscr", "reset-password", "update-account", "wallet",
]

DOMAIN_COMPOUND_KEYWORDS = [
    "login", "signin", "verify", "secure", "security", "account",
    "update", "billing", "support", "wallet", "reset", "auth",
    "recover", "recovery", "confirm", "unlock", "suspend", "alert",
    "password", "credential", "portal", "helpdesk", "id",
]

_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")

# Bounded thread-safe RDAP domain-age cache
_RDAP_CACHE_TTL = 6 * 3600  # 6 hours
_RDAP_CACHE_MAX = 1024
_rdap_cache = OrderedDict()
_rdap_lock = threading.Lock()

PHISHING_THRESHOLD = 55


# ─────────────────────────────────────────────
# PARSING & HELPERS
# ─────────────────────────────────────────────

def _parse_ip(hostname):
    """Return ipaddress object if hostname is an IPv4/IPv6 literal, else None."""
    if not hostname:
        return None
    cleaned = hostname.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_loopback(hostname):
    h = (hostname or "").lower().strip("[]")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    ip_obj = _parse_ip(h)
    return bool(ip_obj and ip_obj.is_loopback)


def _extract_domain_parts(hostname):
    """
    Return (subdomain, domain, suffix) respecting multi-part public suffixes
    and shared hosting platforms (github.io, vercel.app, netlify.app, etc.).
    """
    h = (hostname or "").lower().strip(".").strip("[]")
    if not h or _parse_ip(h) is not None:
        return "", h, ""

    labels = [p for p in h.split(".") if p]
    if len(labels) <= 1:
        return "", h, ""

    # Check shared hosting suffixes first so e.g. paypal-verify.vercel.app
    # yields domain="paypal-verify", suffix="vercel.app".
    for hosting in SHARED_HOSTING_SUFFIXES:
        if h == hosting:
            parts = hosting.split(".")
            return "", parts[0], ".".join(parts[1:])
        if h.endswith("." + hosting):
            prefix = h[: -(len(hosting) + 1)]
            p_labels = [p for p in prefix.split(".") if p]
            if not p_labels:
                return "", hosting, ""
            return ".".join(p_labels[:-1]), p_labels[-1], hosting

    if _TLD_EXTRACT is not None:
        ext = _TLD_EXTRACT(h)
        if ext.domain and ext.suffix:
            return ext.subdomain.lower(), ext.domain.lower(), ext.suffix.lower()

    # Pure-stdlib fallback
    last2 = ".".join(labels[-2:])
    if len(labels) >= 3 and last2 in MULTI_PART_SUFFIXES:
        return ".".join(labels[:-3]), labels[-3], last2
    return ".".join(labels[:-2]), labels[-2], labels[-1]


def get_root_domain(hostname):
    _, domain, suffix = _extract_domain_parts(hostname)
    if domain and suffix:
        return f"{domain}.{suffix}".lower()
    return (hostname or "").lower()


def is_safe_domain(hostname):
    h = (hostname or "").lower().strip(".")
    if not h:
        return False
    return any(h == d or h.endswith("." + d) for d in SAFE_DOMAINS)


def _normalize_confusables(s):
    """Map common homoglyph/leetspeak characters to canonical ASCII letters."""
    return (
        s.lower()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("0", "o")
        .replace("1", "l")
        .replace("i", "l")
        .replace("|", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("8", "b")
    )


def _is_damerau_dist_one(a, b):
    """True iff Damerau-Levenshtein distance between strings a and b is == 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False

    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i, j = diffs
            return a[i] == b[j] and a[j] == b[i]
        return False

    # Ensure a is shorter
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def is_typosquat(domain):
    """Return impersonated brand name if domain looks like a typosquat, else None."""
    d = (domain or "").lower()
    if not d or d in BRANDS or d in NON_TYPO_WORDS:
        return None

    # 1. Explicit map
    for brand, typos in TYPOSQUAT_MAP.items():
        if d in typos:
            return brand

    # 2. Confusable / leetspeak normalization (compare with hyphens stripped only if short)
    norm_d = _normalize_confusables(d)
    for brand in BRANDS:
        if len(brand) >= 5 and norm_d == _normalize_confusables(brand) and d != brand:
            return brand

    # 3. Single-char edit/transposition distance for distinctive brands (len >= 6)
    for brand in EDIT_DISTANCE_BRANDS:
        if _is_damerau_dist_one(d, brand):
            return brand

    return None


def _tokens(text):
    return [t for t in _TOKEN_SPLIT_RE.split((text or "").lower()) if t]


def _find_brand_in_subdomain(subdomain, domain):
    """Match brand as a standalone token in subdomain when root domain is not that brand."""
    sub_tokens = set(_tokens(subdomain))
    dom_tokens = set(_tokens(domain))
    for brand in BRANDS:
        if brand in sub_tokens and domain != brand and brand not in dom_tokens:
            return brand
    return None


def _find_fake_domain_embed(subdomain):
    sub_lower = (subdomain or "").lower()
    for brand in BRANDS:
        for tld in (".com", ".net", ".org", ".co"):
            if f"{brand}{tld}" in sub_lower:
                return f"{brand}{tld} in subdomain"
    return None


def _find_brand_in_domain(domain):
    """Catch paypal-verify.com, apple-id-locked.com, paypallogin.com, etc."""
    d = (domain or "").lower()
    if not d or d in BRANDS:
        return None
    dom_tokens = _tokens(d)

    # Hyphenated / segmented domain containing a brand token + phishing/auth modifier
    if len(dom_tokens) >= 2:
        compound_set = set(DOMAIN_COMPOUND_KEYWORDS)
        for brand in BRANDS:
            if brand in dom_tokens:
                other = set(dom_tokens) - {brand}
                if other & compound_set:
                    return brand

    # Concatenated compound (e.g. "paypallogin", "googleverify")
    for brand in BRANDS:
        if len(brand) >= 5 and (d.startswith(brand) or d.endswith(brand)) and d != brand:
            remainder = d.replace(brand, "", 1).strip("-")
            if remainder in DOMAIN_COMPOUND_KEYWORDS or any(
                kw in remainder for kw in ("login", "signin", "verify", "secure", "account", "billing", "unlock", "suspend")
            ):
                return brand
    return None


# ─────────────────────────────────────────────
# DOMAIN AGE CHECK (RDAP with bounded TTL cache)
# ─────────────────────────────────────────────

def get_domain_age_days(domain):
    """Return domain age in days via RDAP (cached 6h), or None if unavailable."""
    d = (domain or "").lower().strip(".")
    if not d or _parse_ip(d) is not None or "." not in d or not _DOMAIN_LABEL_RE.match(d):
        return None
    if any(d.endswith("." + s) or d == s for s in SHARED_HOSTING_SUFFIXES):
        return None

    now = time.monotonic()
    with _rdap_lock:
        cached = _rdap_cache.get(d)
        if cached is not None:
            age_val, ts = cached
            if now - ts < _RDAP_CACHE_TTL:
                _rdap_cache.move_to_end(d)
                return age_val
            del _rdap_cache[d]

    age_days = None
    try:
        rdap_url = f"https://rdap.org/domain/{d}"
        req = urllib.request.Request(rdap_url, headers={"User-Agent": "PhishGuard/2.1"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read())
        for event in data.get("events", []):
            if event.get("eventAction") in ("registration", "registered"):
                reg_date_str = event.get("eventDate", "")
                if reg_date_str:
                    reg_date = datetime.fromisoformat(reg_date_str.replace("Z", "+00:00"))
                    if reg_date.tzinfo is None:
                        reg_date = reg_date.replace(tzinfo=timezone.utc)
                    age_days = max((datetime.now(reg_date.tzinfo) - reg_date).days, 0)
                    break
    except Exception:
        age_days = None

    with _rdap_lock:
        if len(_rdap_cache) >= _RDAP_CACHE_MAX:
            _rdap_cache.popitem(last=False)
        _rdap_cache[d] = (age_days, now)

    return age_days


def _build_features(url, scheme, signals, probability, is_phishing):
    return {
        "URL Length":          len(url),
        "Uses HTTPS":          "Yes" if scheme == "https" else "No",
        "IP Address as Host":  signals.get("IP Address as Host", "No"),
        "Has @ Symbol":        signals.get("@ Symbol", "No"),
        "Punycode / IDN":      signals.get("Punycode", "No"),
        "Suspicious TLD":      signals.get("Suspicious TLD", "No"),
        "Brand Spoofing":      signals.get("Brand Spoofing", "None"),
        "Fake Domain Embed":   signals.get("Fake Domain Embed", "None"),
        "Typosquatting":       signals.get("Typosquatting", "None"),
        "Hyphens in Domain":   signals.get("Hyphens", "0"),
        "Subdomain Depth":     signals.get("Subdomain Depth", "0"),
        "Encoded Chars (%xx)": signals.get("Encoded Chars", "0"),
        "Phishing Keywords":   signals.get("Keywords", "None"),
        "Domain Age":          signals.get("Domain Age", "Unknown"),
        "Risk Score":          f"{probability}/100",
        "Verdict":             "PHISHING" if is_phishing else "LEGITIMATE",
    }


# ─────────────────────────────────────────────
# CORE DETECTION ENGINE
# ─────────────────────────────────────────────

def normalize_url(raw_url):
    """Strip whitespace and prepend http:// when scheme is missing. Reject non-http schemes."""
    u = (raw_url or "").strip()
    if not u:
        return None, "Empty URL"
    if len(u) > 2048:
        return None, "URL too long"
    if "://" in u:
        scheme = u.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return None, f"Unsupported URL scheme ({scheme})"
        return u, None
    # Reject javascript:, data:, file:, chrome:, about:, etc.
    colon_idx = u.find(":")
    slash_idx = u.find("/")
    if colon_idx != -1 and (slash_idx == -1 or colon_idx < slash_idx):
        prefix = u[:colon_idx].lower()
        if prefix.isalpha():
            return None, f"Unsupported URL scheme ({prefix})"
    return "http://" + u, None


def detect_phishing(url, include_domain_age=True):
    """
    Multi-signal phishing detection.
    Returns: (is_phishing: bool, probability: int, reasons: list, features: dict)
    """
    normalized, err = normalize_url(url)
    if err:
        raw = url or ""
        return True, 90, [err if "long" in err.lower() else "Invalid or unsupported URL"], _build_features(raw, "", {}, 90, True)

    try:
        parsed = urlparse(normalized)
    except Exception:
        return True, 90, ["Malformed URL"], _build_features(url, "", {}, 90, True)

    scheme = (parsed.scheme or "http").lower()
    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc or ""
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower()

    if not hostname:
        return True, 90, ["Missing hostname in URL"], _build_features(url, scheme, {}, 90, True)

    # ── INSTANT SAFE: loopback dev hosts ─────────────────────
    if _is_loopback(hostname):
        feats = _build_features(url, scheme, {}, 0, False)
        return False, 0, ["Local development host — no threats detected"], feats

    # ── INSTANT SAFE: known trusted domain ───────────────────
    if is_safe_domain(hostname):
        feats = _build_features(url, scheme, {}, 0, False)
        return False, 0, ["Trusted domain — no threats detected"], feats

    subdomain, domain, suffix = _extract_domain_parts(hostname)
    host_no_port = hostname.strip("[]")
    ip_obj = _parse_ip(host_no_port)

    score = 0
    reasons = []
    signals = {}
    keyword_hits = []

    # ── SIGNAL 1: IP address as host ─────────────────────────
    if ip_obj is not None:
        if ip_obj.is_private or ip_obj.is_link_local:
            score += 35
            reasons.append("Uses a private IP address instead of a domain name")
            signals["IP Address as Host"] = "Yes (Private IP)"
        else:
            score += 55
            reasons.append("Uses a public IP address instead of a domain name")
            signals["IP Address as Host"] = "Yes"

    # ── SIGNAL 2: Suspicious TLD ─────────────────────────────
    if ip_obj is None and suffix in SUSPICIOUS_TLDS:
        score += 35
        reasons.append(f"Suspicious domain extension (.{suffix})")
        signals["Suspicious TLD"] = f".{suffix}"

    # ── SIGNAL 3: Brand spoofing in subdomain or compound domain ─
    brand_sub = _find_brand_in_subdomain(subdomain, domain) if ip_obj is None else None
    brand_dom = _find_brand_in_domain(domain) if ip_obj is None else None
    if brand_sub:
        score += 45
        reasons.append(f"Brand '{brand_sub}' used in subdomain to spoof real site")
        signals["Brand Spoofing"] = brand_sub
    elif brand_dom:
        score += 55
        reasons.append(f"Brand '{brand_dom}' impersonated inside domain '{domain}'")
        signals["Brand Spoofing"] = brand_dom

    # ── SIGNAL 4: brand.com embedded in subdomain ────────────
    fake_embed = _find_fake_domain_embed(subdomain) if ip_obj is None else None
    if fake_embed:
        score += 50
        reasons.append(f"Fake domain '{fake_embed}' detected")
        signals["Fake Domain Embed"] = fake_embed

    # ── SIGNAL 5: Typosquatting ──────────────────────────────
    typo_brand = is_typosquat(domain) if ip_obj is None else None
    if typo_brand:
        score += 55
        reasons.append(f"Domain '{domain}' looks like a typo of '{typo_brand}' (typosquatting)")
        signals["Typosquatting"] = f"Looks like '{typo_brand}'"

    # ── SIGNAL 6: Punycode / IDN homograph ───────────────────
    if any(lbl.startswith("xn--") for lbl in host_no_port.split(".")):
        score += 35
        reasons.append("Contains punycode (xn--) domain label — possible lookalike attack")
        signals["Punycode"] = "Yes"

    # ── SIGNAL 7: Phishing keywords (host weighted > path) ───
    host_tokens = set(_tokens(f"{subdomain}.{domain}"))
    host_lower = f"{subdomain}.{domain}".lower()
    path_tokens = set(_tokens(path_and_query))
    host_kw_hits = []
    for kw in HOST_PHISHING_KEYWORDS:
        if kw in host_tokens or (len(kw) >= 6 and kw in host_lower):
            host_kw_hits.append(kw)
    path_kw_hits = []
    for kw in PATH_PHISHING_KEYWORDS:
        if kw in path_tokens or (kw in path_and_query and "-" in kw):
            if kw not in host_kw_hits:
                path_kw_hits.append(kw)

    if host_kw_hits:
        score += min(20 + (len(host_kw_hits) - 1) * 10, 40)
        keyword_hits.extend(host_kw_hits)
        reasons.append(f"Phishing keywords in domain: {', '.join(host_kw_hits[:4])}")
    if path_kw_hits:
        score += min(15 + (len(path_kw_hits) - 1) * 5, 25)
        keyword_hits.extend(path_kw_hits)
        reasons.append(f"Suspicious keywords in path: {', '.join(path_kw_hits[:4])}")
    if keyword_hits:
        signals["Keywords"] = ", ".join(dict.fromkeys(keyword_hits))[:80]

    # ── SIGNAL 8: @ symbol in authority (netloc ONLY) ────────
    # Ignores legitimate @ handles in paths (e.g. youtube.com/@mkbhd, medium.com/@user)
    if "@" in netloc:
        score += 55
        reasons.append("URL authority contains '@' symbol (browser obfuscation trick)")
        signals["@ Symbol"] = "Yes"

    # ── SIGNAL 9: Excessive hyphens ──────────────────────────
    hyphen_count = domain.count("-") + subdomain.count("-") if ip_obj is None else 0
    signals["Hyphens"] = str(hyphen_count)
    if hyphen_count >= 4:
        score += 25
        reasons.append(f"Domain has {hyphen_count} hyphens (common in phishing)")
    elif hyphen_count >= 3:
        score += 18
        reasons.append(f"Domain has {hyphen_count} hyphens (common in phishing)")
    elif hyphen_count >= 2:
        score += 10

    # ── SIGNAL 10: Too many subdomains ───────────────────────
    sub_parts = [s for s in subdomain.split(".") if s] if ip_obj is None else []
    signals["Subdomain Depth"] = str(len(sub_parts))
    if len(sub_parts) >= 4:
        score += 20
        reasons.append(f"Excessive subdomains ({len(sub_parts)}) used to hide real domain")
    elif len(sub_parts) >= 3:
        score += 10

    # ── SIGNAL 11: Very long URL ─────────────────────────────
    if len(url) > 300:
        score += 15
        reasons.append(f"Unusually long URL ({len(url)} chars)")
    elif len(url) > 200:
        score += 8

    # ── SIGNAL 12: Encoded characters ────────────────────────
    hex_count = len(_HEX_RE.findall(url))
    signals["Encoded Chars"] = str(hex_count)
    if hex_count > 15:
        score += 15
        reasons.append(f"Many encoded characters ({hex_count}) hiding real content")
    elif hex_count > 8:
        score += 8

    # ── SIGNAL 13: No HTTPS ──────────────────────────────────
    if scheme != "https":
        score += 8
        reasons.append("Not using HTTPS (insecure connection)")

    # ── SIGNAL 14: Numeric domain ────────────────────────────
    if ip_obj is None and domain and domain.isdigit():
        score += 25
        reasons.append("Domain is purely numeric")

    # ── SIGNAL 15: Domain age (RDAP) ─────────────────────────
    root = f"{domain}.{suffix}" if domain and suffix else None
    if include_domain_age and ip_obj is None and root:
        age_days = get_domain_age_days(root)
        if age_days is not None:
            if age_days < 30:
                score += 40
                reasons.append(f"Very new domain — only {age_days} days old (high phishing risk)")
                signals["Domain Age"] = f"{age_days} days (NEW ⚠️)"
            elif age_days < 90:
                score += 20
                reasons.append(f"Recently registered domain — {age_days} days old")
                signals["Domain Age"] = f"{age_days} days (recent)"
            else:
                signals["Domain Age"] = f"{age_days} days"
        else:
            signals["Domain Age"] = "Unknown"

    # ── DECISION ─────────────────────────────────────────────
    probability = min(score, 100)
    is_phishing = score >= PHISHING_THRESHOLD

    if not reasons:
        reasons.append("No suspicious patterns detected")

    return is_phishing, probability, reasons, _build_features(url, scheme, signals, probability, is_phishing)
