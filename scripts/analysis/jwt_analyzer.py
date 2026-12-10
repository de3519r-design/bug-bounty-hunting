#!/usr/bin/env python3
"""jwt_analyzer.py — offline JWT configuration analysis (decode + flag; no cracking).

Usage: jwt_analyzer.py <token>  |  jwt_analyzer.py --file token.txt
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.authz import analyse_jwt

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("token", nargs="?")
    ap.add_argument("--file")
    args = ap.parse_args()
    token = args.token
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            token = fh.read().strip()
    if not token:
        ap.error("provide a token or --file")
    print(json.dumps(analyse_jwt(token), indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
