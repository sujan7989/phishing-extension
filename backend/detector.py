"""
PhishGuard Detection Engine (v2.2.0) — pure-Python heuristic scorer.
Returns exact per-signal score attribution (`breakdown`), supports mixed-script
Unicode homograph detection, multi-part public suffixes, shared hosting
platforms, and optional cached RDAP domain age + public threat feed lookup.
"""

from collections import OrderedDict
from datetime import datetime, timezone
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import urlparse

try:
    import tldextract
    _TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except Exception:
    _TLD_EXTRACT = None

# ─────────────────────────────────────────────
# KNOWN SAFE DOMAINS — never flag these
# Do NOT add shared user-content hosts (github.io, vercel.app,
# netlify.app, onrender.com, pages.dev, etc.).
# ─────────────────────────────────────────────
SAFE_DOMAINS = {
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
}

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

SHARED_HOSTING_SUFFIXES = {
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "onrender.com", "herokuapp.com", "web.app",
    "firebaseapp.com", "appspot.com", "azurewebsites.net",
    "s3.amazonaws.com", "glitch.me", "replit.app", "surge.sh", "fly.dev",
}

SUSPICIOUS_TLDS = {
    "fake", "phish", "xyz", "tk", "ml", "ga", "cf", "gq",
    "top", "click", "loan", "work", "date", "racing", "download",
    "stream", "gdn", "bid", "win", "men", "accountant", "zip",
    "mov", "sbs", "cfd", "cyou", "icu", "monster",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "rebrand.ly",
    "cutt.ly", "shorturl.at", "ow.ly", "rb.gy", "v.gd",
}

BRANDS = [
    "paypal", "ebay", "amazon", "apple", "microsoft", "google",
    "facebook", "instagram", "netflix", "chase", "wellsfargo",
    "citibank", "hsbc", "barclays", "twitter", "whatsapp", "youtube",
    "linkedin", "dropbox", "spotify", "discord", "telegram", "zoom",
    "coinbase", "binance", "metamask", "stripe", "steam", "roblox",
    "paytm", "phonepe", "razorpay", "hdfcbank", "icicibank",
]

EDIT_DISTANCE_BRANDS = [
    "paypal", "google", "amazon", "microsoft", "facebook", "instagram",
    "netflix", "linkedin", "dropbox", "whatsapp", "telegram", "wellsfargo",
    "citibank", "barclays", "spotify", "discord", "twitter", "youtube",
    "coinbase", "binance", "metamask", "razorpay", "hdfcbank", "icicibank",
]

NON_TYPO_WORDS = {"goggle", "goggles", "boggle", "stear"}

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

DOMAIN_COMPOUND_KEYWORDS = {
    "login", "signin", "verify", "secure", "security", "account",
    "update", "billing", "support", "wallet", "reset", "auth",
    "recover", "recovery", "confirm", "unlock", "suspend", "alert",
    "password", "credential", "portal", "helpdesk", "id",
}

_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")

# Bounded thread-safe RDAP domain-age cache
_RDAP_CACHE_TTL = 6 * 3600
_RDAP_CACHE_MAX = 1024
_rdap_cache = OrderedDict()
_rdap_lock = threading.Lock()

# Optional OpenPhish public feed cache (in-memory, non-blocking refresh)
_OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
_FEED_TTL = 6 * 3600
_FEED_MAX = 50000
_feed_urls = set()
_feed_last_updated = 0.0
_feed_lock = threading.Lock()
_feed_refreshing = False

PHISHING_THRESHOLD = 55


# ─────────────────────────────────────────────
# PARSING & HELPERS
# ─────────────────────────────────────────────

def _parse_ip(hostname):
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


def _is_non_public_ip(ip_obj):
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _has_non_ascii_homograph(hostname):
    """True when hostname contains non-ASCII chars (e.g. Cyrillic/Greek lookalikes)."""
    return any(ord(ch) > 127 for ch in (hostname or ""))


def _extract_domain_parts(hostname):
    h = (hostname or "").lower().strip(".").strip("[]")
    if not h or _parse_ip(h) is not None:
        return "", h, ""

    labels = [p for p in h.split(".") if p]
    if len(labels) <= 1:
        return "", h, ""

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


def is_shortener_url(url):
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().strip(".")
        if host.startswith("www."):
            host = host[4:]
        return host in SHORTENER_DOMAINS
    except Exception:
        return False


def _normalize_confusables(s):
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
    d = (domain or "").lower()
    if not d or d in BRANDS or d in NON_TYPO_WORDS:
        return None
    for brand, typos in TYPOSQUAT_MAP.items():
        if d in typos:
            return brand
    norm_d = _normalize_confusables(d)
    for brand in BRANDS:
        if len(brand) >= 5 and norm_d == _normalize_confusables(brand) and d != brand:
            return brand
    for brand in EDIT_DISTANCE_BRANDS:
        if _is_damerau_dist_one(d, brand):
            return brand
    return None


def _tokens(text):
    return [t for t in _TOKEN_SPLIT_RE.split((text or "").lower()) if t]


def _find_brand_in_subdomain(subdomain, domain):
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
    d = (domain or "").lower()
    if not d or d in BRANDS:
        return None
    dom_tokens = _tokens(d)
    if len(dom_tokens) >= 2:
        for brand in BRANDS:
            if brand in dom_tokens:
                other = set(dom_tokens) - {brand}
                if other & DOMAIN_COMPOUND_KEYWORDS:
                    return brand
    for brand in BRANDS:
        if len(brand) >= 5 and (d.startswith(brand) or d.endswith(brand)) and d != brand:
            remainder = d.replace(brand, "", 1).strip("-")
            if remainder in DOMAIN_COMPOUND_KEYWORDS or any(
                kw in remainder for kw in ("login", "signin", "verify", "secure", "account", "billing", "unlock", "suspend")
            ):
                return brand
    return None


# ─────────────────────────────────────────────
# OPTIONAL THREAT FEED (non-blocking refresh)
# ─────────────────────────────────────────────

def _canonical_feed_key(url):
    try:
        p = urlparse(url.strip())
        if p.scheme not in ("http", "https") or not p.hostname:
            return None
        path = (p.path or "/").rstrip("/") or "/"
        return f"{p.hostname.lower()}{path}"
    except Exception:
        return None


def _refresh_threat_feed_worker():
    global _feed_urls, _feed_last_updated, _feed_refreshing
    try:
        req = urllib.request.Request(_OPENPHISH_FEED_URL, headers={"User-Agent": "PhishGuard/2.2"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            raw = resp.read(2_000_000).decode("utf-8", errors="ignore")
        new_set = set()
        for line in raw.splitlines():
            key = _canonical_feed_key(line)
            if key:
                new_set.add(key)
            if len(new_set) >= _FEED_MAX:
                break
        if new_set:
            with _feed_lock:
                _feed_urls = new_set
                _feed_last_updated = time.monotonic()
    except Exception:
        with _feed_lock:
            _feed_last_updated = time.monotonic() - (_FEED_TTL - 900)  # retry in 15 min
    finally:
        with _feed_lock:
            _feed_refreshing = False


def maybe_refresh_threat_feed():
    """Kick off a background refresh if stale. Never blocks request handling."""
    global _feed_refreshing
    now = time.monotonic()
    with _feed_lock:
        if _feed_refreshing or (now - _feed_last_updated < _FEED_TTL and _feed_last_updated > 0):
            return
        _feed_refreshing = True
    t = threading.Thread(target=_refresh_threat_feed_worker, daemon=True)
    t.start()


def is_in_threat_feed(url):
    key = _canonical_feed_key(url)
    if not key:
        return False
    with _feed_lock:
        return key in _feed_urls


def get_threat_feed_count():
    with _feed_lock:
        return len(_feed_urls)


# ─────────────────────────────────────────────
# SSRF-SAFE URL SHORTENER EXPANDER
# ─────────────────────────────────────────────

def _resolve_public_host(hostname):
    """Raise ValueError if hostname resolves to any private/loopback/reserved IP."""
    ip_literal = _parse_ip(hostname)
    if ip_literal is not None:
        if _is_non_public_ip(ip_literal):
            raise ValueError("Blocked non-public destination IP")
        return
    infos = socket.getaddrinfo(hostname, None)
    if not infos:
        raise ValueError("Unable to resolve host")
    for info in infos:
        addr = info[4][0]
        ip_obj = _parse_ip(addr)
        if ip_obj is None or _is_non_public_ip(ip_obj):
            raise ValueError("Blocked non-public destination IP")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def expand_short_url(raw_url, max_hops=5):
    """Safely expand known URL shorteners without following redirects to private IPs."""
    normalized, err = normalize_url(raw_url)
    if err:
        return {"error": err}
    if not is_shortener_url(normalized):
        return {"original_url": raw_url, "final_url": normalized, "hops": 0, "expanded": False}

    opener = urllib.request.build_opener(_NoRedirectHandler())
    current = normalized
    hops = 0

    try:
        while hops < max_hops:
            parsed = urlparse(current)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                return {"error": "Invalid redirect destination"}
            _resolve_public_host(parsed.hostname)

            req = urllib.request.Request(
                current,
                method="HEAD",
                headers={"User-Agent": "PhishGuard/2.2"},
            )
            try:
                resp = opener.open(req, timeout=4)
                status = resp.getcode()
                location = resp.headers.get("Location")
                resp.close()
            except urllib.error.HTTPError as e:
                status = e.code
                location = e.headers.get("Location") if e.headers else None
                if status in (403, 405) and not location:
                    req_get = urllib.request.Request(
                        current,
                        method="GET",
                        headers={"User-Agent": "PhishGuard/2.2"},
                    )
                    try:
                        resp = opener.open(req_get, timeout=4)
                        status = resp.getcode()
                        location = resp.headers.get("Location")
                        resp.close()
                    except urllib.error.HTTPError as e2:
                        status = e2.code
                        location = e2.headers.get("Location") if e2.headers else None

            if status in (301, 302, 303, 307, 308) and location:
                next_url = urllib.parse.urljoin(current, location)
                next_norm, next_err = normalize_url(next_url)
                if next_err:
                    break
                current = next_norm
                hops += 1
            else:
                break
    except ValueError as ve:
        return {"error": str(ve)}
    except Exception:
        return {"error": "Could not expand shortened URL"}

    return {
        "original_url": raw_url,
        "final_url": current,
        "hops": hops,
        "expanded": current != normalized,
    }


# ─────────────────────────────────────────────
# DOMAIN AGE CHECK (RDAP with bounded TTL cache)
# ─────────────────────────────────────────────

def get_domain_age_days(domain):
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
        req = urllib.request.Request(rdap_url, headers={"User-Agent": "PhishGuard/2.2"})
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
        "Threat Feed Match":   signals.get("Threat Feed", "No"),
        "Hyphens in Domain":   signals.get("Hyphens", "0"),
        "Subdomain Depth":     signals.get("Subdomain Depth", "0"),
        "Encoded Chars (%xx)": signals.get("Encoded Chars", "0"),
        "Phishing Keywords":   signals.get("Keywords", "None"),
        "Domain Age":          signals.get("Domain Age", "Unknown"),
        "Risk Score":          f"{probability}/100",
        "Verdict":             "PHISHING" if is_phishing else "LEGITIMATE",
    }


def normalize_url(raw_url):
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
    colon_idx = u.find(":")
    slash_idx = u.find("/")
    if colon_idx != -1 and (slash_idx == -1 or colon_idx < slash_idx):
        prefix = u[:colon_idx].lower()
        if prefix.isalpha():
            return None, f"Unsupported URL scheme ({prefix})"
    return "http://" + u, None


def detect_phishing_detailed(url, include_domain_age=True, check_feed=False):
    """
    Rich multi-signal detection returning dict with exact score attribution breakdown.
    """
    normalized, err = normalize_url(url)
    if err:
        raw = url or ""
        reason = err if "long" in err.lower() else "Invalid or unsupported URL"
        breakdown = [{"signal": "Invalid URL", "detail": reason, "points": 90, "severity": "high"}]
        return {
            "is_phishing": True,
            "probability": 90,
            "raw_score": 90,
            "reasons": [reason],
            "features": _build_features(raw, "", {}, 90, True),
            "breakdown": breakdown,
        }

    try:
        parsed = urlparse(normalized)
    except Exception:
        breakdown = [{"signal": "Malformed URL", "detail": "Unable to parse URL", "points": 90, "severity": "high"}]
        return {
            "is_phishing": True,
            "probability": 90,
            "raw_score": 90,
            "reasons": ["Malformed URL"],
            "features": _build_features(url, "", {}, 90, True),
            "breakdown": breakdown,
        }

    scheme = (parsed.scheme or "http").lower()
    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc or ""
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower()

    if not hostname:
        breakdown = [{"signal": "Missing Hostname", "detail": "No hostname in URL", "points": 90, "severity": "high"}]
        return {
            "is_phishing": True,
            "probability": 90,
            "raw_score": 90,
            "reasons": ["Missing hostname in URL"],
            "features": _build_features(url, scheme, {}, 90, True),
            "breakdown": breakdown,
        }

    if _is_loopback(hostname):
        return {
            "is_phishing": False,
            "probability": 0,
            "raw_score": 0,
            "reasons": ["Local development host — no threats detected"],
            "features": _build_features(url, scheme, {}, 0, False),
            "breakdown": [],
        }

    if is_safe_domain(hostname):
        return {
            "is_phishing": False,
            "probability": 0,
            "raw_score": 0,
            "reasons": ["Trusted domain — no threats detected"],
            "features": _build_features(url, scheme, {}, 0, False),
            "breakdown": [],
        }

    subdomain, domain, suffix = _extract_domain_parts(hostname)
    host_no_port = hostname.strip("[]")
    ip_obj = _parse_ip(host_no_port)

    score = 0
    reasons = []
    signals = {}
    breakdown = []
    keyword_hits = []

    def add(points, signal_name, reason_text, severity="medium"):
        nonlocal score
        score += points
        if reason_text:
            reasons.append(reason_text)
        breakdown.append({
            "signal": signal_name,
            "detail": reason_text or signal_name,
            "points": points,
            "severity": severity,
        })

    # 0. Threat feed match (optional OpenPhish public feed)
    if check_feed and is_in_threat_feed(normalized):
        signals["Threat Feed"] = "Yes (OpenPhish)"
        add(95, "Threat Feed Match", "Listed in verified phishing threat feed (OpenPhish)", "high")

    # 1. IP address as host
    if ip_obj is not None:
        if ip_obj.is_private or ip_obj.is_link_local:
            signals["IP Address as Host"] = "Yes (Private IP)"
            add(35, "IP Address as Host", "Uses a private IP address instead of a domain name", "medium")
        else:
            signals["IP Address as Host"] = "Yes"
            add(55, "IP Address as Host", "Uses a public IP address instead of a domain name", "high")

    # 2. Suspicious TLD
    if ip_obj is None and suffix in SUSPICIOUS_TLDS:
        signals["Suspicious TLD"] = f".{suffix}"
        add(35, "Suspicious TLD", f"Suspicious domain extension (.{suffix})", "medium")

    # 3. Brand spoofing
    brand_sub = _find_brand_in_subdomain(subdomain, domain) if ip_obj is None else None
    brand_dom = _find_brand_in_domain(domain) if ip_obj is None else None
    if brand_sub:
        signals["Brand Spoofing"] = brand_sub
        add(45, "Brand Spoofing", f"Brand '{brand_sub}' used in subdomain to spoof real site", "high")
    elif brand_dom:
        signals["Brand Spoofing"] = brand_dom
        add(55, "Brand Spoofing", f"Brand '{brand_dom}' impersonated inside domain '{domain}'", "high")

    # 4. Fake domain embed
    fake_embed = _find_fake_domain_embed(subdomain) if ip_obj is None else None
    if fake_embed:
        signals["Fake Domain Embed"] = fake_embed
        add(50, "Fake Domain Embed", f"Fake domain '{fake_embed}' detected", "high")

    # 5. Typosquatting
    typo_brand = is_typosquat(domain) if ip_obj is None else None
    if typo_brand:
        signals["Typosquatting"] = f"Looks like '{typo_brand}'"
        add(55, "Typosquatting", f"Domain '{domain}' looks like a typo of '{typo_brand}' (typosquatting)", "high")

    # 6. Punycode / Unicode homograph attack
    if any(lbl.startswith("xn--") for lbl in host_no_port.split(".")):
        signals["Punycode"] = "Yes (Punycode)"
        add(35, "Punycode / IDN", "Contains punycode (xn--) domain label — possible lookalike attack", "medium")
    elif _has_non_ascii_homograph(host_no_port):
        signals["Punycode"] = "Yes (Unicode IDN)"
        add(35, "Punycode / IDN", "Contains non-ASCII Unicode characters in domain — possible homograph attack", "medium")

    # 7. Phishing keywords (host weighted > path)
    host_lower = f"{subdomain}.{domain}".lower()
    host_tokens = set(_tokens(host_lower))
    path_tokens = set(_tokens(path_and_query))
    host_kw_hits = [kw for kw in HOST_PHISHING_KEYWORDS if kw in host_tokens or (len(kw) >= 6 and kw in host_lower)]
    path_kw_hits = [
        kw for kw in PATH_PHISHING_KEYWORDS
        if (kw in path_tokens or (kw in path_and_query and "-" in kw)) and kw not in host_kw_hits
    ]

    if host_kw_hits:
        pts = min(20 + (len(host_kw_hits) - 1) * 10, 40)
        keyword_hits.extend(host_kw_hits)
        add(pts, "Domain Keywords", f"Phishing keywords in domain: {', '.join(host_kw_hits[:4])}", "medium")
    if path_kw_hits:
        pts = min(15 + (len(path_kw_hits) - 1) * 5, 25)
        keyword_hits.extend(path_kw_hits)
        add(pts, "Path Keywords", f"Suspicious keywords in path: {', '.join(path_kw_hits[:4])}", "low")
    if keyword_hits:
        signals["Keywords"] = ", ".join(dict.fromkeys(keyword_hits))[:80]

    # 8. @ symbol in authority ONLY
    if "@" in netloc:
        signals["@ Symbol"] = "Yes"
        add(55, "Has @ Symbol", "URL authority contains '@' symbol (browser obfuscation trick)", "high")

    # 9. Hyphens
    hyphen_count = domain.count("-") + subdomain.count("-") if ip_obj is None else 0
    signals["Hyphens"] = str(hyphen_count)
    if hyphen_count >= 4:
        add(25, "Hyphens in Domain", f"Domain has {hyphen_count} hyphens (common in phishing)", "medium")
    elif hyphen_count >= 3:
        add(18, "Hyphens in Domain", f"Domain has {hyphen_count} hyphens (common in phishing)", "low")
    elif hyphen_count >= 2:
        add(10, "Hyphens in Domain", f"Domain has {hyphen_count} hyphens", "low")

    # 10. Subdomain depth
    sub_parts = [s for s in subdomain.split(".") if s] if ip_obj is None else []
    signals["Subdomain Depth"] = str(len(sub_parts))
    if len(sub_parts) >= 4:
        add(20, "Subdomain Depth", f"Excessive subdomains ({len(sub_parts)}) used to hide real domain", "medium")
    elif len(sub_parts) >= 3:
        add(10, "Subdomain Depth", f"{len(sub_parts)} subdomain levels detected", "low")

    # 11. Long URL
    if len(url) > 300:
        add(15, "URL Length", f"Unusually long URL ({len(url)} chars)", "low")
    elif len(url) > 200:
        add(8, "URL Length", f"Long URL ({len(url)} chars)", "low")

    # 12. Encoded chars
    hex_count = len(_HEX_RE.findall(url))
    signals["Encoded Chars"] = str(hex_count)
    if hex_count > 15:
        add(15, "Encoded Chars (%xx)", f"Many encoded characters ({hex_count}) hiding real content", "low")
    elif hex_count > 8:
        add(8, "Encoded Chars (%xx)", f"{hex_count} percent-encoded characters", "low")

    # 13. No HTTPS
    if scheme != "https":
        add(8, "Uses HTTPS", "Not using HTTPS (insecure connection)", "low")

    # 14. Numeric domain
    if ip_obj is None and domain and domain.isdigit():
        add(25, "Numeric Domain", "Domain is purely numeric", "medium")

    # 15. Domain age (RDAP)
    root = f"{domain}.{suffix}" if domain and suffix else None
    if include_domain_age and ip_obj is None and root:
        age_days = get_domain_age_days(root)
        if age_days is not None:
            if age_days < 30:
                signals["Domain Age"] = f"{age_days} days (NEW ⚠️)"
                add(40, "Domain Age", f"Very new domain — only {age_days} days old (high phishing risk)", "high")
            elif age_days < 90:
                signals["Domain Age"] = f"{age_days} days (recent)"
                add(20, "Domain Age", f"Recently registered domain — {age_days} days old", "medium")
            else:
                signals["Domain Age"] = f"{age_days} days"
        else:
            signals["Domain Age"] = "Unknown"

    probability = min(score, 100)
    is_phishing = score >= PHISHING_THRESHOLD
    if not reasons:
        reasons.append("No suspicious patterns detected")

    # Sort breakdown highest impact first
    breakdown.sort(key=lambda b: b["points"], reverse=True)

    return {
        "is_phishing": is_phishing,
        "probability": probability,
        "raw_score": score,
        "reasons": reasons,
        "features": _build_features(url, scheme, signals, probability, is_phishing),
        "breakdown": breakdown,
    }


def detect_phishing(url, include_domain_age=True, check_feed=False):
    """Backward-compatible tuple wrapper around detect_phishing_detailed."""
    res = detect_phishing_detailed(url, include_domain_age=include_domain_age, check_feed=check_feed)
    return res["is_phishing"], res["probability"], res["reasons"], res["features"]
