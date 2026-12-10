#!/usr/bin/env python3
"""evidence_exporter.py — export a finding's evidence index (hashes + metadata; files stay in the store).

Usage: evidence_exporter.py --store data/evidence --finding 'program|asset|title'
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.evidence import EvidenceStore

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--store", required=True)
    ap.add_argument("--finding", required=True)
    args = ap.parse_args()
    store = EvidenceStore(args.store)
    entries = store.for_finding(args.finding)
    for e in entries:
        e["integrity_ok"] = store.verify(e)
    print(json.dumps(entries, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
