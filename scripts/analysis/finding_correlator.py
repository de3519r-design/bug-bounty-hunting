#!/usr/bin/env python3
"""finding_correlator.py — group registry findings by asset/classification to spot chains and duplicates.

Usage: finding_correlator.py registry.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from collections import defaultdict

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("registry")
    args = ap.parse_args()
    with open(args.registry, encoding="utf-8") as fh:
        records = json.load(fh)
    by_asset = defaultdict(list)
    for r in records:
        by_asset[r.get("asset", "")].append(r.get("title", ""))
    chains = {a: t for a, t in by_asset.items() if len(t) > 1}
    print(json.dumps({"assets_with_multiple_findings": chains,
                      "total_findings": len(records)}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
