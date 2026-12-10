#!/usr/bin/env python3
"""dns_resolver.py — resolve hosts and report record hints (stdlib DNS).

Usage: dns_resolver.py host1 [host2 ...]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.reconnaissance import dns_records_hint

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("hosts", nargs="+")
    args = ap.parse_args()
    print(json.dumps([dns_records_hint(h) for h in args.hosts], indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
