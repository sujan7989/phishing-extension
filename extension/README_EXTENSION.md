# PhishGuard Browser Extension (v2.0.0)

Quick guide for loading and using PhishGuard on Chrome, Edge, or Brave.

## Installation (No Backend Setup Required)

1. Download or clone the repository.
2. Open `chrome://extensions/` (or `edge://extensions/`).
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked** and select the `extension/` folder.
5. Pin **PhishGuard** to your toolbar.

PhishGuard connects automatically to the live API and falls back seamlessly to its built-in local detector if offline.

## Using the Extension

- **Automatic Protection**: Malicious URLs are blocked before they load with a red shield icon and warning page.
- **Pause / Resume**: Click the toolbar icon and toggle the switch in the header.
- **Manual URL Scan**: Paste any URL into the popup input box to inspect it without opening it.
- **Trusted Domains**: Click **Trust This Site** on a warning page, or manage your trusted list under **Dashboard → Trusted Domains**.
- **Security Analysis**: Click **View AI Analysis & VirusTotal** for full feature breakdown, domain age, page signals, and VirusTotal results.
- **Settings**: Open **Dashboard → Protection Settings** to configure content analysis, notifications, warning countdown timer, or a custom local backend URL.
- **Export History**: Download scan history as **CSV** or print/save as **PDF** from the Dashboard.

## Optional: Run Backend Locally

```bash
pip install -r requirements.txt
python backend/app_simple.py
```

The extension automatically detects `http://127.0.0.1:5000` if the live API is unreachable, or you can enter `http://127.0.0.1:5000` in **Dashboard → Protection Settings**.

## Privacy

- Safe domains and local dev hosts (`localhost`, `127.0.0.1`) are skipped before making any API request.
- History, trusted domains, and settings are stored locally inside `chrome.storage.local`.
- No `<all_urls>` host permission and no exposed `web_accessible_resources`.

## License

MIT — see root `LICENSE` file.
