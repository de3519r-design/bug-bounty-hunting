#!/usr/bin/env python3
"""asset_classifier.py — classify hosts: live/dead by DNS, wildcard membership, internal-looking flags.

Usage: asset_classifier.py --input hosts.txt
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reconnaissance import resolve

def classify(host):
    internal = ".corp." in host or host.startswith(("intranet.", "internal."))
    return {"host": host, "resolves": bool(resolve(host)),
            "internal_looking": internal,
            "note": "internal-looking hosts are never testing-authorised by wildcard match alone" if internal else ""}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True)
    args = ap.parse_args()
    with open(args.input, encoding="utf-8") as fh:
        hosts = [l.strip() for l in fh if l.strip()]
    print(json.dumps([classify(h) for h in hosts], indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
