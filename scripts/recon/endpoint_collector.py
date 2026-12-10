#!/usr/bin/env python3
"""endpoint_collector.py — collect, normalise and dedupe endpoints from URL lists and JS sources.

Usage: endpoint_collector.py --urls urls.txt [--js app.js]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reconnaissance import dedupe_endpoints, extract_js_endpoints

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--urls")
    ap.add_argument("--js")
    args = ap.parse_args()
    urls = []
    if args.urls:
        with open(args.urls, encoding="utf-8") as fh:
            urls = [l.strip() for l in fh if l.strip()]
    js_eps = []
    if args.js:
        with open(args.js, encoding="utf-8") as fh:
            js_eps = extract_js_endpoints(fh.read())
    print(json.dumps({"endpoints": dedupe_endpoints(urls),
                      "js_endpoints": js_eps}, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
