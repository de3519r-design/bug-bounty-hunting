#!/usr/bin/env python3
"""evidence_checker.py — verify evidence consistency + integrity for a finding / evidence store.

Usage: evidence_checker.py finding.json [--store data/evidence]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.validation import evidence_consistency
from modules.evidence import EvidenceStore

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("finding")
    ap.add_argument("--store")
    args = ap.parse_args()
    with open(args.finding, encoding="utf-8") as fh:
        rec = json.load(fh)
    problems = evidence_consistency(rec)
    integrity = None
    if args.store:
        store = EvidenceStore(args.store)
        key = "%s|%s|%s" % (rec.get("program"), rec.get("asset"), rec.get("title"))
        integrity = all(store.verify(e) for e in store.for_finding(key))
    print(json.dumps({"problems": problems, "evidence_integrity_ok": integrity}, indent=2))
    return 2 if problems else 0
if __name__ == "__main__":
    sys.exit(main())
