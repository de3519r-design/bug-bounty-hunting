#!/usr/bin/env python3
"""database_migrator.py — create/migrate the repo-local research DB and print its schema version.

Usage: database_migrator.py --db data/research.db
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.db import ResearchDB

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True)
    args = ap.parse_args()
    db = ResearchDB(args.db)
    version = db.migrate()
    db.close()
    print(json.dumps({"db": args.db, "schema_version": version}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
