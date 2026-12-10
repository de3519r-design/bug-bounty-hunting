#!/usr/bin/env python3
"""header_analyzer.py — security-header + misconfiguration analysis on a saved headers JSON.

Usage: header_analyzer.py headers.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.vuln_analysis import analyse_security_headers
from modules.reconnaissance import security_header_report

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file")
    args = ap.parse_args()
    with open(args.file, encoding="utf-8") as fh:
        headers = json.load(fh)
    print(json.dumps({"presence": security_header_report(headers),
                      "observations": analyse_security_headers(headers)}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
