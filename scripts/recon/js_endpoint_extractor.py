#!/usr/bin/env python3
"""js_endpoint_extractor.py — extract API-looking paths from a JavaScript file.

Usage: js_endpoint_extractor.py app.js
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reconnaissance import extract_js_endpoints

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file")
    args = ap.parse_args()
    with open(args.file, encoding="utf-8") as fh:
        print(json.dumps(extract_js_endpoints(fh.read()), indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
