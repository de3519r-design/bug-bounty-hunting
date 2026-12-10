#!/usr/bin/env python3
"""subdomain_manager.py — merge, dedupe and classify subdomain lists against a program scope.

Usage: subdomain_manager.py --program-config cfg.json --input subs.txt [--db data/research.db]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.scope import filter_scope, load_exclusions
from core.db import ResearchDB

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--program-config", required=True)
    ap.add_argument("--input", required=True)
    ap.add_argument("--db")
    args = ap.parse_args()
    with open(args.program_config, encoding="utf-8") as fh:
        cfg = json.load(fh)
    with open(args.input, encoding="utf-8") as fh:
        hosts = sorted({l.strip().lower() for l in fh if l.strip()})
    inside, outside = filter_scope(hosts, cfg, load_exclusions(cfg))
    if args.db:
        db = ResearchDB(args.db); db.migrate()
        db.add_program(cfg["program_id"])
        for h in inside: db.add_asset(cfg["program_id"], h, True)
        for h in outside: db.add_asset(cfg["program_id"], h, False)
        db.close()
    print(json.dumps({"total": len(hosts), "in_scope": inside,
                      "out_of_scope": outside}, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
