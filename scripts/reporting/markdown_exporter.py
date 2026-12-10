#!/usr/bin/env python3
"""markdown_exporter.py — render a finding report JSON to Markdown.

Usage: markdown_exporter.py report.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reporting import render_markdown

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report")
    args = ap.parse_args()
    with open(args.report, encoding="utf-8") as fh:
        print(render_markdown(json.load(fh)))
    return 0
if __name__ == "__main__":
    sys.exit(main())
