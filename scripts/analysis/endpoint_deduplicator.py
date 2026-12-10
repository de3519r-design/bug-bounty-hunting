#!/usr/bin/env python3
"""endpoint_deduplicator.py — dedupe a URL list into a normalised endpoint inventory.

Usage: endpoint_deduplicator.py urls.txt
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reconnaissance import dedupe_endpoints

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file")
    args = ap.parse_args()
    with open(args.file, encoding="utf-8") as fh:
        urls = [l.strip() for l in fh if l.strip()]
    print(json.dumps(dedupe_endpoints(urls), indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
