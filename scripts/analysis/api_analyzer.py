#!/usr/bin/env python3
"""api_analyzer.py — analyse an OpenAPI spec: inventory, auth schemes, unauthenticated endpoints, BOLA candidates.

Usage: api_analyzer.py openapi.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.api_research import parse_openapi, auth_mechanisms, unauthenticated_endpoints, bola_candidates

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("spec")
    args = ap.parse_args()
    with open(args.spec, encoding="utf-8") as fh:
        spec = json.load(fh)
    inv = parse_openapi(spec)
    print(json.dumps({"endpoints": inv, "auth_schemes": auth_mechanisms(spec),
                      "unauthenticated": unauthenticated_endpoints(inv),
                      "bola_candidates": bola_candidates(inv)}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
