#!/usr/bin/env python3
"""severity_assessor.py — severity guidance lookup; never auto-assigns severity to a finding.

Usage: severity_assessor.py --tier high
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.config import load_severity

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tier", required=True)
    args = ap.parse_args()
    sev = load_severity()
    if args.tier not in sev["tiers"]:
        print("unknown tier %r; tiers: %s" % (args.tier, sev["tiers"])); return 1
    print(json.dumps({"tier": args.tier, "guidance": sev["guidance"][args.tier],
                      "note": "Severity is justified per finding from demonstrated impact; this is guidance only."}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
