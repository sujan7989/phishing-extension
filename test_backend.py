"""Quick smoke test for PhishGuard API (stdlib only — no extra packages needed)."""

import json
import sys
import urllib.error
import urllib.request

DEFAULT_BASE = "http://127.0.0.1:5000"


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE).rstrip("/")
    cases = [
        ("http://paypal-verify.tk", "phishing"),
        ("https://paypal.com.attacker.net/verify", "phishing"),
        ("https://paypa1.com/login", "phishing"),
        ("https://www.google.com", "legitimate"),
        ("https://www.amazon.co.uk/dp/B09G9FPHY6", "legitimate"),
        ("https://medium.com/@author/article", "legitimate"),
    ]

    failed = 0
    for test_url, expected in cases:
        try:
            status, body = post_json(f"{base}/predict", {"url": test_url})
            got = body.get("prediction")
            ok = status == 200 and got == expected
            mark = "PASS" if ok else "FAIL"
            print(f"[{mark}] {test_url} -> {got} ({body.get('probability')}%) [expected: {expected}]")
            if not ok:
                failed += 1
        except urllib.error.URLError as e:
            print(f"[ERROR] {test_url} -> {e}")
            failed += 1

    print(f"\nPassed {len(cases) - failed}/{len(cases)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
