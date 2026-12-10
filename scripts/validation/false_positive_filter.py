#!/usr/bin/env python3
"""false_positive_filter.py — classify a candidate finding (modules/validation).

Usage: false_positive_filter.py finding.json [--reproduced] [--out-of-scope]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.validation import classify_fp

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("finding")
    ap.add_argument("--reproduced", action="store_true")
    ap.add_argument("--not-reproduced", action="store_true")
    ap.add_argument("--out-of-scope", action="store_true")
    args = ap.parse_args()
    with open(args.finding, encoding="utf-8") as fh:
        rec = json.load(fh)
    reproduced = True if args.reproduced else (False if args.not_reproduced else None)
    in_scope = False if args.out_of_scope else None
    print(json.dumps({"classification": classify_fp(rec, reproduced, in_scope)}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
