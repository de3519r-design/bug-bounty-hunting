#!/usr/bin/env python3
"""research_state_sync.py — export XEIRAN coverage for a program into the repo-local DB as a coverage note/incident-free snapshot.

Usage: research_state_sync.py --program acronis --db data/research.db
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import subprocess
from core.db import ResearchDB
XEIRAN = os.path.expanduser("~/workspace/xeiran/core/xeiran.py")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--program", required=True)
    ap.add_argument("--db", required=True)
    args = ap.parse_args()
    p = subprocess.run([sys.executable, XEIRAN, "research", "coverage", "get", "--program", args.program],
                       capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        print("XEIRAN coverage read failed"); return 1
    db = ResearchDB(args.db); db.migrate(); db.add_program(args.program); db.close()
    print(json.dumps({"program": args.program, "xeiran_coverage": (p.stdout or "").strip()}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
