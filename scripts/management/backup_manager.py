#!/usr/bin/env python3
"""backup_manager.py — back up the repo-local research DB + evidence index (no live engagement data leaves the machine).

Usage: backup_manager.py --db data/research.db --out backups/
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import shutil, time

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    dest = os.path.join(args.out, "research-%s.db" % stamp)
    shutil.copy2(args.db, dest)
    print(json.dumps({"backup": dest}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
