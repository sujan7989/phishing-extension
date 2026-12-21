# PhishGuard v2.5 — Multi-Layer Phishing Detection Chrome Extension

Real-time phishing protection for Chrome, Edge, and Brave (Manifest V3). Combines instant offline heuristics with exact risk-score attribution, domain age (RDAP), verified threat feed lookup, SSRF-safe URL shortener expansion, page content & anchor-text spoofing detection, right-click link scanning, and VirusTotal intelligence.

![PhishGuard Icon](extension/icons/icon128.png)

---

## Screenshots

| Warning Page (Zero-Scroll) | Security Analysis Report |
|:---:|:---:|
| ![Warning Page](docs/screenshots/warning.png) | ![Analysis Report](docs/screenshots/details.png) |

| Toolbar Popup (Gauge + Shortener Expander) | Dashboard (Light) | Dashboard (Dark) |
|:---:|:---:|:---:|
| ![Popup](docs/screenshots/popup.png) | ![Dashboard Light](docs/screenshots/dashboard-light.png) | ![Dashboard Dark](docs/screenshots/dashboard-dark.png) |

---

## Protection Architecture

```
Navigation / Right-Click Link Scan
      ↓
Layer 0 — Personal Allowlist & Blocklist (instant custom rules, JSON import/export)
      ↓
Layer 1 — Local Heuristic Engine (extension/local_detector.js, < 1 ms offline)
          Intercepted early via webNavigation.onBeforeNavigate + exact score breakdown
      ↓
Layer 2 — Backend API (backend/app_simple.py on Render or localhost)
          RDAP domain age (6h cache) + optional OpenPhish threat feed (6h refresh)
          + SSRF-safe URL shortener expander (/expand)
      ↓
Layer 3 — Content Script (extension/content.js)
          Cross-domain password forms, whole-word title spoofing, suspicious script TLDs,
          hidden/data iframes, and anchor-text mismatch link warnings (dashed outline)
      ↓
Layer 4 — VirusTotal Intelligence (Security Analysis Report)
          90+ antivirus engines cross-check (15-min TTL cache)
```

---

## Highlights in v2.5.0

- **Right-click "Scan link with PhishGuard"** — Inspect any link before clicking (expands `bit.ly`, `tinyurl.com`, `t.co`, etc. safely) with clickable OS notifications that open the full report.
- **Anchor-text mismatch warnings** — Highlights links that display a brand domain (e.g. `https://paypal.com`) while actually pointing somewhere else (toggleable in Settings).
- **Exact Risk Score Attribution** — Every warning and analysis page explains the exact point contribution of each signal (`Brand Spoofing: +55`, `Suspicious TLD: +35`, `Domain Keywords: +20`, etc.).
- **Unicode / Mixed-Script Homograph Detection** — Catches both `xn--` punycode and Cyrillic/Greek lookalike characters.
- **Zero-Scroll Warning Page** — Fits cleanly on laptop screens with inline Trust confirmation (zero native `alert()`/`confirm()` popups), smart hover/hidden-aware countdown, and a **2×2 action grid**.
- **Flagged-First Analysis Report** — Plain-English "What should I do?" guidance, attribution bars, flagged signals sorted to the top, VirusTotal card, Copy JSON report, and synced Dark Mode.
- **Redesigned Popup** — Circular SVG risk gauge, live toolbar hover tooltip, synced Dark Mode, Settings gear shortcut, quick `+ Trust this domain`, shortener-expanding manual scanner, and 1-click **Test Protection**.
- **Dashboard & Rules Manager** — 3 charts (Daily Threats, Detection Breakdown, **Top Triggered Signals**), source badges, Risk/Date/Source filters, row **Re-scan**, **Trusted Domains + Personal Blocklist** with JSON Import/Export, formula-safe CSV export, and HTML-escaped PDF export.
- **Security & Privacy Hardened** — Zero `<all_urls>` host permission, zero `web_accessible_resources`, zero `innerHTML`/`outerHTML`/`alert()`/`confirm()` sinks, serialized storage queues (zero simultaneous-tab races), and `chrome.alarms` MV3 keep-alive.

---

## Installation (Chrome / Edge / Brave)

1. Clone or download this repository (or download the ZIP artifact from the **Actions** tab).
2. Open `chrome://extensions/` (or `edge://extensions/`).
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the `extension/` folder.
5. Click the PhishGuard icon and hit **Test Protection →** to see a safe simulated block instantly (or visit `http://paypal-verify-demo.fake/login`).

### Optional: Run the Backend Locally

```bash
pip install -r requirements.txt
python backend/app_simple.py
```

The extension automatically falls back to `http://127.0.0.1:5000` / `http://localhost:5000`, or you can enter a custom backend URL under **Dashboard → Protection Settings**.

### Optional: Run the ML Model Server (`backend/app.py`)

```bash
pip install -r backend/requirements-ml.txt
python backend/train_model.py
python backend/app.py
```

---

## API Endpoints

Live default base URL: `https://phishing-extension-tib4.onrender.com`

| Method & Path | Purpose | Rate Limit |
|---------------|---------|------------|
| `GET /` · `GET /health` | Health check, version, `vt_configured`, `threat_feed_count` | 60/min |
| `GET /predict?url=...` · `POST /predict` | Multi-signal URL analysis + `breakdown` + RDAP + threat feed | 60/min |
| `POST /expand` | SSRF-safe shortener expansion + phishing scan of final destination | 20/min |
| `POST /virustotal` | VirusTotal v3 lookup (15-min TTL cache) | 10/min |
| `POST /report` | Submit user-reported phishing URL (validated, capped) | 10/min |

Set `ENABLE_THREAT_FEED=0` to disable background OpenPhish feed refresh if running in an air-gapped environment.

---

## Automated Tests

```bash
# Python unit tests (plus Flask route tests when Flask is installed)
python -m unittest discover -s tests -p "test_*.py" -v

# Extension JS parity, manifest, icon, XSS/dialog & content-script tests
node --test tests/test_extension.js

# Live or local API smoke test (stdlib only)
python test_backend.py https://phishing-extension-tib4.onrender.com
```

---

## Project Structure

```
phishing-extension/
├── .github/workflows/ci.yml  # GitHub Actions tests + extension ZIP packaging
├── backend/
│   ├── detector.py           # Shared heuristic, homograph, RDAP, feed & SSRF-safe expander
│   ├── app_simple.py         # Production Flask API (Render / local)
│   ├── app.py                # Optional RandomForest ML Flask API
│   ├── features.py           # ML feature extractor
│   ├── train_model.py        # RandomForest training script
│   ├── requirements.txt      # Slim API dependencies (Render)
│   └── requirements-ml.txt   # Optional ML server dependencies
├── extension/
│   ├── manifest.json         # Chrome MV3 config (v2.5.0)
│   ├── local_detector.js     # Shared offline/instant JS detector with breakdown
│   ├── background.js         # Service worker (Layers 0–3, webNavigation, contextMenus)
│   ├── content.js            # Content script (credential theft + anchor-text warnings)
│   ├── popup.html / .js      # SVG gauge popup, shortener scan, dark mode, quick demo
│   ├── simple_warning.html/.js # Zero-scroll warning page with inline Trust confirmation
│   ├── details.html / .js    # Score attribution bars, flagged-first table & VirusTotal
│   ├── dashboard.html / .js  # 3 charts, filters, rules import/export, settings, exports
│   ├── chart.umd.min.js      # Bundled Chart.js
│   ├── icons/                # Crisp normal + alert shield PNGs (16–128px)
│   └── README_EXTENSION.md   # Quick end-user guide
├── docs/screenshots/         # Real Chrome screenshots
├── tests/
│   ├── test_detector.py      # Python unit & Flask endpoint tests
│   └── test_extension.js     # Node.js parity, manifest & security tests
├── test_backend.py           # Stdlib smoke test
├── Procfile                  # Gunicorn process config
├── render.yaml               # Render blueprint
├── requirements.txt          # Root dependencies
└── LICENSE                   # MIT
```

---

## License & Disclaimer

MIT License — free to use, modify, and distribute.

PhishGuard is a defensive security tool for educational and protective purposes. No heuristic engine can guarantee 100% protection against every phishing attack — always verify sensitive links carefully.
