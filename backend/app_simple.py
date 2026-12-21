from collections import OrderedDict
from datetime import datetime, timezone
import base64
import json
import os
import threading
import time
import urllib.error
import urllib.request

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

try:
    from werkzeug.middleware.proxy_fix import ProxyFix
except ImportError:
    ProxyFix = None

try:
    from backend.detector import (
        detect_phishing,
        detect_phishing_detailed,
        expand_short_url,
        get_threat_feed_count,
        is_shortener_url,
        maybe_refresh_threat_feed,
        normalize_url,
    )
except ImportError:
    from detector import (
        detect_phishing,
        detect_phishing_detailed,
        expand_short_url,
        get_threat_feed_count,
        is_shortener_url,
        maybe_refresh_threat_feed,
        normalize_url,
    )

app = Flask(__name__)

if ProxyFix is not None:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

CORS(app, resources={r"/*": {"origins": [
    "chrome-extension://*",
    "http://127.0.0.1:5000",
    "http://localhost:5000",
    "https://phishing-extension-tib4.onrender.com",
    "https://phishguard-api.onrender.com",
]}})

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["60 per minute"],
    storage_uri="memory://",
)

ENABLE_THREAT_FEED = os.environ.get("ENABLE_THREAT_FEED", "1") != "0"
VT_API_KEY = os.environ.get("VT_API_KEY", "")
_VT_CACHE_TTL = 15 * 60
_VT_CACHE_MAX = 512
_vt_cache = OrderedDict()
_vt_lock = threading.Lock()

_REPORTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports.json")
_MAX_REPORTS = 1000
_reports_lock = threading.Lock()

if ENABLE_THREAT_FEED:
    maybe_refresh_threat_feed()


def virustotal_check(url):
    if not VT_API_KEY:
        return {"error": "VirusTotal API key not configured"}

    normalized, err = normalize_url(url)
    if err:
        return {"error": err}

    now = time.monotonic()
    with _vt_lock:
        cached = _vt_cache.get(normalized)
        if cached is not None:
            result, ts = cached
            if now - ts < _VT_CACHE_TTL:
                _vt_cache.move_to_end(normalized)
                return result
            del _vt_cache[normalized]

    try:
        url_id = base64.urlsafe_b64encode(normalized.encode("utf-8")).decode("ascii").rstrip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        req = urllib.request.Request(api_url, headers={"x-apikey": VT_API_KEY})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        result = {
            "engines_detected": malicious + suspicious,
            "engines_total":    total,
            "malicious":        malicious,
            "suspicious":       suspicious,
            "harmless":         harmless,
            "undetected":       undetected,
            "vt_link":          f"https://www.virustotal.com/gui/url/{url_id}",
            "verdict":          "malicious" if malicious > 0 else "suspicious" if suspicious > 0 else "clean",
        }
        with _vt_lock:
            if len(_vt_cache) >= _VT_CACHE_MAX:
                _vt_cache.popitem(last=False)
            _vt_cache[normalized] = (result, now)
        return result
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "error": "URL not yet in VirusTotal database",
                "vt_link": "https://www.virustotal.com",
            }
        if e.code == 429:
            return {"error": "VirusTotal rate limit reached — try again shortly"}
        return {"error": f"VirusTotal API error ({e.code})"}
    except Exception:
        return {"error": "VirusTotal lookup failed — try again shortly"}


def _save_report(entry):
    with _reports_lock:
        reports = []
        if os.path.exists(_REPORTS_FILE):
            try:
                with open(_REPORTS_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        reports = loaded
            except (OSError, json.JSONDecodeError):
                reports = []
        reports.append(entry)
        if len(reports) > _MAX_REPORTS:
            reports = reports[-_MAX_REPORTS:]
        with open(_REPORTS_FILE, "w", encoding="utf-8") as f:
            json.dump(reports, f, indent=2)


@app.route("/")
@app.route("/health")
def home():
    if ENABLE_THREAT_FEED:
        maybe_refresh_threat_feed()
    return jsonify({
        "status":            "success",
        "message":           "✅ PhishGuard API is running",
        "version":           "2.2.0",
        "vt_configured":     bool(VT_API_KEY),
        "threat_feed_count": get_threat_feed_count(),
    })


@app.route("/predict", methods=["GET", "POST"])
@limiter.limit("60 per minute")
def predict():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        url = (data.get("url") or "").strip() if isinstance(data.get("url"), str) else ""
    else:
        url = (request.args.get("url") or "").strip()

    if not url:
        return jsonify({"status": "error", "message": "No URL provided"}), 400

    normalized, err = normalize_url(url)
    if err:
        return jsonify({"status": "error", "message": err}), 400

    if ENABLE_THREAT_FEED:
        maybe_refresh_threat_feed()

    try:
        res = detect_phishing_detailed(url, include_domain_age=True, check_feed=ENABLE_THREAT_FEED)
        prediction = "phishing" if res["is_phishing"] else "legitimate"
        reason = "; ".join(res["reasons"][:3])
        return jsonify({
            "status":      "success",
            "url":         url,
            "prediction":  prediction,
            "probability": res["probability"],
            "raw_score":   res["raw_score"],
            "reason":      reason,
            "reasons":     res["reasons"],
            "features":    res["features"],
            "breakdown":   res["breakdown"],
            "is_shortener": is_shortener_url(normalized),
        })
    except Exception:
        return jsonify({"status": "error", "message": "Analysis failed"}), 500


@app.route("/expand", methods=["POST"])
@limiter.limit("20 per minute")
def expand_route():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url")
    url = raw_url.strip() if isinstance(raw_url, str) else ""

    normalized, err = normalize_url(url)
    if err:
        return jsonify({"status": "error", "message": err}), 400

    exp = expand_short_url(normalized)
    if "error" in exp:
        return jsonify({"status": "error", "message": exp["error"]}), 400

    target = exp["final_url"]
    if ENABLE_THREAT_FEED:
        maybe_refresh_threat_feed()
    res = detect_phishing_detailed(target, include_domain_age=True, check_feed=ENABLE_THREAT_FEED)
    return jsonify({
        "status":       "success",
        "original_url": exp["original_url"],
        "final_url":    target,
        "hops":         exp["hops"],
        "expanded":     exp["expanded"],
        "prediction":   "phishing" if res["is_phishing"] else "legitimate",
        "probability":  res["probability"],
        "raw_score":    res["raw_score"],
        "reason":       "; ".join(res["reasons"][:3]),
        "reasons":      res["reasons"],
        "features":     res["features"],
        "breakdown":    res["breakdown"],
    })


@app.route("/report", methods=["POST"])
@limiter.limit("10 per minute")
def report():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url")
    url = raw_url.strip() if isinstance(raw_url, str) else ""
    raw_reason = data.get("reason")
    reason = (raw_reason.strip() if isinstance(raw_reason, str) else "User reported phishing")[:500]

    normalized, err = normalize_url(url)
    if err:
        return jsonify({"status": "error", "message": err}), 400

    entry = {
        "url":       normalized,
        "reason":    reason or "User reported phishing",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        _save_report(entry)
        return jsonify({"status": "success", "message": "Report stored"})
    except Exception:
        return jsonify({"status": "error", "message": "Failed to store report"}), 500


@app.route("/virustotal", methods=["POST"])
@limiter.limit("10 per minute")
def virustotal_route():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url")
    url = raw_url.strip() if isinstance(raw_url, str) else ""

    normalized, err = normalize_url(url)
    if err:
        return jsonify({"status": "error", "message": err}), 400

    result = virustotal_check(normalized)
    return jsonify({"status": "success", "virustotal": result})


@app.errorhandler(429)
def rate_limit_handler(e):
    return jsonify({"status": "error", "message": "Too many requests. Slow down."}), 429


@app.errorhandler(404)
def not_found(e):
    return jsonify({"status": "error", "message": "Endpoint not found"}), 404


if __name__ == "__main__":
    print("✅ PhishGuard v2.2.0 running on http://127.0.0.1:5000")
    app.run(debug=False, host="127.0.0.1", port=5000)
