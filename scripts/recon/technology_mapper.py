#!/usr/bin/env python3
"""technology_mapper.py — fingerprint technologies from a saved headers JSON file.

Usage: technology_mapper.py headers.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reconnaissance import fingerprint, security_header_report

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file")
    args = ap.parse_args()
    with open(args.file, encoding="utf-8") as fh:
        headers = json.load(fh)
    print(json.dumps({"technologies": fingerprint(headers),
                      "security_headers": security_header_report(headers)}, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
