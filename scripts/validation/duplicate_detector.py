#!/usr/bin/env python3
"""duplicate_detector.py — compute a finding's dedupe hash and check a registry for it.

Usage: duplicate_detector.py finding.json [registry.json]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.db import dedupe_hash

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("finding")
    ap.add_argument("registry", nargs="?")
    args = ap.parse_args()
    with open(args.finding, encoding="utf-8") as fh:
        rec = json.load(fh)
    h = dedupe_hash(rec["program"], rec["asset"], rec["title"])
    dup = None
    if args.registry:
        with open(args.registry, encoding="utf-8") as fh:
            for r in json.load(fh):
                if dedupe_hash(r["program"], r["asset"], r["title"]) == h:
                    dup = r.get("title"); break
    print(json.dumps({"dedupe_hash": h, "duplicate_of": dup}, indent=2))
    return 2 if dup else 0
if __name__ == "__main__":
    sys.exit(main())
