#!/usr/bin/env python3
"""report_generator.py — generate a report for a VERIFIED finding (MD+JSON, optional HTML/CSV inventory).

Usage: report_generator.py finding.json --out-md r.md --out-json r.json [--html r.html]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reporting import build_report, render_markdown, render_html

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("finding")
    ap.add_argument("--out-md")
    ap.add_argument("--out-json")
    ap.add_argument("--html")
    args = ap.parse_args()
    with open(args.finding, encoding="utf-8") as fh:
        rec = json.load(fh)
    if rec.get("state") not in ("VERIFIED", "REPORT_READY", "SUBMITTED", "ACCEPTED"):
        print("REFUSED: report generation requires a VERIFIED-or-later finding (state=%s)" % rec.get("state"))
        return 2
    rep = build_report(rec)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as fh: fh.write(render_markdown(rep))
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as fh: json.dump(rep, fh, indent=2)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh: fh.write(render_html(rep))
    if not (args.out_md or args.out_json or args.html):
        print(render_markdown(rep))
    return 0
if __name__ == "__main__":
    sys.exit(main())
