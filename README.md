# PhishGuard — Multi-Layer Phishing Detection Chrome Extension

Real-time phishing protection for Chrome and Edge (Manifest V3). Inspects URLs locally in milliseconds, enriches detections with domain age (RDAP) and VirusTotal intelligence, analyzes live page content for credential-theft signals, and keeps your browsing history and settings in your browser.

![PhishGuard Icon](https://raw.githubusercontent.com/sujan7989/phishing-extension/main/extension/icons/icon128.png)

---

## How It Works

```
You visit a website
      ↓
Layer 1 — Instant local check (extension/local_detector.js)
          Shared heuristic engine runs offline in < 1 ms (zero network delay)
      ↓
Layer 2 — Backend API check (backend/app_simple.py on Render or localhost)
          Full URL engine + RDAP domain registration age check (6h cached)
      ↓
Layer 3 — Page content analysis (extension/content.js)
          Detects cross-domain password forms, spoofed titles, suspicious scripts,
          and hidden iframes on loaded pages — blocks severe credential-theft combos
      ↓
Layer 4 — VirusTotal intelligence (Security Analysis Report)
          Cross-checks URLs against 90+ antivirus engines (15-min cached)
```

- **Local dev hosts (`localhost`, `127.0.0.1`, `::1`)** and **verified safe domains** are skipped automatically.
- **Offline-ready**: Even if the backend is unreachable or sleeping, Layer 1 local protection and manual URL scanning continue working.

---

## Detection Signals

| Signal | Details |
|--------|---------|
| IP Address as Host | Public IPs flagged directly; private LAN IPs flagged when paired with auth paths; loopback dev servers allowed |
| Suspicious TLD | High-abuse extensions (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.fake`, `.xyz`, `.top`, `.click`, `.zip`, `.mov`, etc.) — mainstream TLDs like `.tech`, `.site`, `.online`, `.app`, `.dev`, `.io` are **not** penalized |
| Brand Spoofing | Catches brands in subdomains (`paypal.evil.com`), hyphenated domains (`paypal-verify.com`), and compound domains (`paypallogin.com`) — respects multi-part suffixes (`.co.uk`, `.co.in`, `.com.au`) and shared hosting platforms (`vercel.app`, `netlify.app`, `github.io`, `onrender.com`) |
| Fake Domain Embed | Catches `paypal.com.attacker.net` style subdomains |
| Typosquatting | Confusable/leetspeak normalization + Damerau-Levenshtein edit-distance-1 detection (`paypa1`, `g00g1e`, `rnicrosoft`, `amaz0n`, `netfl1x`, etc.) |
| Punycode / IDN | Flags `xn--` lookalike domains |
| Authority `@` Obfuscation | Checks `@` in URL authority only (allows legitimate paths like `youtube.com/@channel` and `medium.com/@author`) |
| Phishing Keywords | Separate hostname vs path scoring so legitimate docs or blog URLs are not false-positived |
| Structure Signals | Excessive hyphens, deep subdomains, numeric domains, long URLs, heavy `%xx` encoding, missing HTTPS |
| Domain Age (RDAP) | `< 30 days` (+40), `< 90 days` (+20), cached 6h server-side |
| Content Signals (Layer 3) | Cross-domain password form actions, whole-word brand title spoofing, suspicious script TLDs, hidden/data iframes |

---

## Features

- **Instant Blocking & Red Alert Icon** — Redirects phishing navigations to a clear warning page with per-tab detection isolation (opening multiple flagged tabs never mixes up reports).
- **Popup Quick Scanner** — Live status indicator (`API Online` / `Local Mode`), one-click protection toggle, current page verdict, live page content signals, and offline-capable manual URL scanner.
- **Security Analysis Report** — Full feature breakdown, color-coded badges, page content & domain age signals, and VirusTotal engine counts.
- **Dashboard & Settings** — Daily threat chart, doughnut breakdown (dark-mode aware), top blocked domains, **Trusted Domains manager** (add/remove), **custom backend URL**, toggles for content analysis/notifications/auto-close countdown, **500-entry history** with search/filter, and safe **CSV/PDF export**.
- **Privacy & Security Hardened** — Zero `<all_urls>` host permission, zero exposed `web_accessible_resources`, zero `innerHTML` injection sinks, `chrome.alarms` MV3 keep-alive (replaces unreliable `setInterval`).

---

## Installation (Chrome / Edge / Brave)

1. Clone or download this repository (or download the ZIP from GitHub and extract it).
2. Open `chrome://extensions/` (or `edge://extensions/`).
3. Enable **Developer mode** (top-right).
4. Click **Load unpacked** and select the `extension/` folder.
5. Click the PhishGuard toolbar icon — protection is active immediately.

### Optional: Run the Backend Locally

```bash
pip install -r requirements.txt
python backend/app_simple.py
```

The extension automatically falls back to `http://127.0.0.1:5000` (and `http://localhost:5000`), or you can set your local URL under **Dashboard → Protection Settings**.

### Optional: Run the ML Model Server (`backend/app.py`)

```bash
pip install -r backend/requirements-ml.txt
python backend/train_model.py   # if retraining phishing_model.pkl
python backend/app.py
```

---

## Running Tests

### Backend / Detector Unit Tests (Python 3.9+)
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

### Extension Detector & Security Static Checks (Node.js 18+)
```bash
node --test tests/test_extension.js
```

### Live or Local API Smoke Test
```bash
python test_backend.py http://127.0.0.1:5000
python test_backend.py https://phishing-extension-tib4.onrender.com
```

---

## API Endpoints

Live default base URL: `https://phishing-extension-tib4.onrender.com`

| Method & Path | Purpose | Rate Limit |
|---------------|---------|------------|
| `GET /` · `GET /health` | Health check + version + `vt_configured` flag | 60/min |
| `GET /predict?url=...` · `POST /predict` | Multi-signal URL analysis + domain age | 60/min |
| `POST /virustotal` | VirusTotal v3 lookup (15-min TTL cache) | 10/min |
| `POST /report` | Submit user-reported phishing URL (validated, capped) | 10/min |

Example `POST /predict` request:
```json
{ "url": "https://paypal-verify-account.fake" }
```

---

## Project Structure

```
phishing-extension/
├── backend/
│   ├── detector.py           # Pure-Python heuristic + RDAP detection engine
│   ├── app_simple.py         # Production Flask API (Render / local)
│   ├── app.py                # Optional RandomForest ML Flask API
│   ├── features.py           # ML feature extractor
│   ├── train_model.py        # RandomForest training script
│   ├── requirements.txt      # Slim API dependencies (Render)
│   └── requirements-ml.txt   # Optional ML server dependencies
├── extension/
│   ├── manifest.json         # Chrome MV3 config (v2.0.0)
│   ├── local_detector.js     # Shared offline/instant JS detection engine
│   ├── background.js         # Service worker (alarms, per-tab tracking, Layer 1-3)
│   ├── content.js            # Content script (Layer 3 page inspection)
│   ├── popup.html / .js      # Toolbar popup + quick scanner + toggle
│   ├── simple_warning.html/.js # Block warning page with smart countdown
│   ├── details.html / .js    # Security Analysis Report + VirusTotal card
│   ├── dashboard.html / .js  # Charts, history, trusted domains, settings, exports
│   ├── chart.umd.min.js      # Bundled Chart.js library
│   ├── icons/                # Crisp normal + alert PNG shield icons (16-128px)
│   └── README_EXTENSION.md   # Quick end-user extension guide
├── tests/
│   ├── test_detector.py      # Python detector + API route tests
│   └── test_extension.js     # Node.js parity, manifest & XSS/security checks
├── test_backend.py           # Stdlib smoke test for live/local API
├── Procfile                  # Gunicorn process config
├── render.yaml               # Render blueprint with /health check
├── requirements.txt          # Root slim dependencies for Render
└── LICENSE                   # MIT
```

---

## Deploy Your Own Backend on Render

1. Fork this repository.
2. On [render.com](https://render.com), click **New → Blueprint** (or Web Service) and connect your fork.
3. Render reads `render.yaml` (`pip install -r requirements.txt` and `gunicorn backend.app_simple:app`).
4. Optional: add environment variable `VT_API_KEY` (free key from [virustotal.com](https://www.virustotal.com)).
5. Paste your new backend URL into **Dashboard → Protection Settings → Backend API URL**.

---

## License & Disclaimer

MIT License — free to use, modify, and distribute.

PhishGuard is a defensive security tool built for educational and protective purposes. Heuristic detection reduces phishing risk but cannot guarantee 100% protection against every threat — always verify sensitive links carefully.
