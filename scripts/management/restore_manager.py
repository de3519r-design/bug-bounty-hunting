#!/usr/bin/env python3
"""restore_manager.py — restore a DB backup after an integrity check.

Usage: restore_manager.py --backup backups/research-X.db --db data/research.db
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import shutil, sqlite3

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--backup", required=True)
    ap.add_argument("--db", required=True)
    args = ap.parse_args()
    conn = sqlite3.connect(args.backup)
    ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
    conn.close()
    if ok != "ok":
        print("REFUSED: backup failed integrity_check: %s" % ok); return 2
    shutil.copy2(args.backup, args.db)
    print(json.dumps({"restored": args.db, "integrity": ok}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
