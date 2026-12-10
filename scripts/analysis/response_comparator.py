#!/usr/bin/env python3
"""response_comparator.py — compare two held responses (status, headers, body hash/length) for differential review.

Usage: response_comparator.py respA.json respB.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import hashlib

def load(p):
    with open(p, encoding="utf-8") as fh: return json.load(fh)

def digest(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()[:16]

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("a"); ap.add_argument("b")
    args = ap.parse_args()
    a, b = load(args.a), load(args.b)
    ha, hb = a.get("headers", {}), b.get("headers", {})
    print(json.dumps({
        "status": [a.get("status"), b.get("status")],
        "body_sha": [digest(a.get("body", "")), digest(b.get("body", ""))],
        "body_equal": a.get("body") == b.get("body"),
        "headers_only_a": sorted(set(ha) - set(hb)),
        "headers_only_b": sorted(set(hb) - set(ha))}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
