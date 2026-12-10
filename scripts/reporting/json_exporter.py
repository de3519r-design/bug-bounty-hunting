#!/usr/bin/env python3
"""json_exporter.py — export registry/DB findings as JSON.

Usage: json_exporter.py --db data/research.db [--program id]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.db import ResearchDB

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--program")
    args = ap.parse_args()
    db = ResearchDB(args.db)
    rows = [{k: r[k] for k in ("id", "program", "asset", "title", "classification", "state")}
            for r in db.findings(args.program)]
    db.close()
    print(json.dumps(rows, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
