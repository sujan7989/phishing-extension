"""
Optional ML-backed PhishGuard Flask server (uses backend/phishing_model.pkl).
For production Render deployment, see backend/app_simple.py.
Install ML dependencies with: pip install -r backend/requirements-ml.txt
"""

from datetime import datetime, timezone
import json
import os
import threading

from flask import Flask, jsonify, request
from flask_cors import CORS
import joblib
import pandas as pd

try:
    from backend.detector import normalize_url
    from backend.features import extract_features, extract_reasons
except ImportError:
    from detector import normalize_url
    from features import extract_features, extract_reasons

app = Flask(__name__)

CORS(app, resources={r"/*": {"origins": [
    "chrome-extension://*",
    "http://127.0.0.1:5000",
    "http://localhost:5000",
]}})

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_MODEL_PATH = os.path.join(_BASE_DIR, "phishing_model.pkl")
_REPORTS_FILE = os.path.join(_BASE_DIR, "reports.json")
_MAX_REPORTS = 1000
_reports_lock = threading.Lock()

model, feature_cols = None, None
try:
    model, feature_cols = joblib.load(_MODEL_PATH)
    print(f"✅ ML model loaded with {len(feature_cols)} features")
except Exception as e:
    print(f"❌ Error loading ML model at {_MODEL_PATH}: {e}")


@app.route("/")
@app.route("/health")
def home():
    return jsonify({
        "status": "success",
        "message": "✅ PhishGuard ML API is running",
        "model_loaded": model is not None,
        "routes": {
            "predict": "/predict (GET/POST)",
            "report": "/report (POST)",
        },
    })


@app.route("/predict", methods=["GET", "POST"])
def predict():
    if model is None or not feature_cols:
        return jsonify({
            "status": "error",
            "message": "ML model not available — run python backend/train_model.py first",
        }), 500

    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        url = (data.get("url") or "").strip() if isinstance(data.get("url"), str) else ""
    else:
        url = (request.args.get("url") or "").strip()

    normalized, err = normalize_url(url)
    if err:
        return jsonify({"status": "error", "message": err}), 400

    try:
        feats = extract_features(normalized)
        X = pd.DataFrame([feats])[feature_cols]

        raw_pred = str(model.predict(X)[0]).lower().strip()
        is_phishing = raw_pred in ("phishing", "1", "bad", "malicious")

        phishing_prob = None
        if hasattr(model, "predict_proba"):
            classes = [str(c).lower().strip() for c in model.classes_]
            proba = model.predict_proba(X)[0]
            phish_idx = next(
                (i for i, c in enumerate(classes) if c in ("phishing", "1", "bad", "malicious")),
                None,
            )
            if phish_idx is not None:
                phishing_prob = round(float(proba[phish_idx]) * 100, 2)
                is_phishing = phishing_prob >= 50.0

        reasons = extract_reasons(normalized)
        return jsonify({
            "status": "success",
            "url": url,
            "prediction": "phishing" if is_phishing else "legitimate",
            "probability": phishing_prob if phishing_prob is not None else (85.0 if is_phishing else 15.0),
            "reason": "; ".join(reasons),
            "features": feats,
        })
    except Exception:
        return jsonify({"status": "error", "message": "Prediction failed"}), 500


@app.route("/report", methods=["POST"])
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
        "url": normalized,
        "reason": reason or "User reported phishing",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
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
        return jsonify({"status": "success", "message": "Report stored"})
    except Exception:
        return jsonify({"status": "error", "message": "Failed to store report"}), 500


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
