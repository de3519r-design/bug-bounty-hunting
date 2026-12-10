#!/usr/bin/env python3
"""recon_exporter.py — export assets/endpoints from the research DB to JSON, CSV or Markdown.

Usage: recon_exporter.py --db data/research.db --program <id> --format json|csv|md
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import csv, io
from core.db import ResearchDB

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--program", required=True)
    ap.add_argument("--format", choices=["json", "csv", "md"], default="json")
    args = ap.parse_args()
    db = ResearchDB(args.db)
    assets = db.assets(args.program)
    db.close()
    if args.format == "json":
        print(json.dumps(assets, indent=2))
    elif args.format == "csv":
        buf = io.StringIO(); wtr = csv.writer(buf)
        wtr.writerow(["host", "in_scope"])
        for a in assets: wtr.writerow([a["host"], a["in_scope"]])
        print(buf.getvalue())
    else:
        print("| host | in_scope |")
        print("|---|---|")
        for a in assets: print("| %s | %s |" % (a["host"], a["in_scope"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
