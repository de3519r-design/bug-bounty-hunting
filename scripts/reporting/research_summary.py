#!/usr/bin/env python3
"""research_summary.py — summarise a research DB: programs, assets, findings by state, tool runs.

Usage: research_summary.py --db data/research.db
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from collections import Counter
from core.db import ResearchDB

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True)
    args = ap.parse_args()
    db = ResearchDB(args.db)
    findings = db.findings()
    runs = db.conn.execute("SELECT COUNT(*) c FROM tool_runs").fetchone()["c"]
    progs = db.conn.execute("SELECT COUNT(*) c FROM programs").fetchone()["c"]
    assets = db.conn.execute("SELECT COUNT(*) c FROM assets").fetchone()["c"]
    db.close()
    print(json.dumps({"programs": progs, "assets": assets, "tool_runs": runs,
                      "findings_total": len(findings),
                      "findings_by_state": dict(Counter(f["state"] for f in findings))}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
