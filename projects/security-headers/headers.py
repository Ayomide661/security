#!/usr/bin/env python3
"""Report common security headers missing from a website you are allowed to test."""
import argparse
import sys
import urllib.error
import urllib.request

EXPECTED = {
    "strict-transport-security": "Tells browsers to use HTTPS only",
    "content-security-policy": "Limits where scripts and content load from",
    "x-content-type-options": "Stops MIME type sniffing",
    "x-frame-options": "Limits framing (clickjacking)",
    "referrer-policy": "Controls referrer leakage",
}


def missing_headers(headers):
    present = {name.lower() for name in headers}
    return {name: why for name, why in EXPECTED.items() if name not in present}


def fetch_headers(url):
    request = urllib.request.Request(url, headers={"User-Agent": "header-check/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return list(response.headers.keys())
    except urllib.error.HTTPError as error:
        print(f"Note: server returned {error.code}; checking that response.")
        return list(error.headers.keys())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    args = parser.parse_args()
    if not args.url.startswith(("http://", "https://")):
        parser.error("URL must start with http:// or https://")
    try:
        missing = missing_headers(fetch_headers(args.url))
    except OSError as error:
        print(f"Request failed: {error}")
        return 2
    for name, why in missing.items():
        print(f"MISSING {name}: {why}")
    if not missing:
        print("All checked headers are present.")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
