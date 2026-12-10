#!/usr/bin/env python3
"""scope_validator.py — validate a scope file against a program config (same rules as the hunt.sh gate).

Usage: scope_validator.py --program-config cfg.json --scope-file scope.txt
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.scope import filter_scope, load_exclusions

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--program-config", required=True)
    ap.add_argument("--scope-file", required=True)
    args = ap.parse_args()
    with open(args.program_config, encoding="utf-8") as fh:
        cfg = json.load(fh)
    with open(args.scope_file, encoding="utf-8") as fh:
        hosts = [l.strip() for l in fh if l.strip()]
    inside, outside = filter_scope(hosts, cfg, load_exclusions(cfg))
    print(json.dumps({"in_scope": inside, "rejected": outside}, indent=2))
    return 2 if outside else 0
if __name__ == "__main__":
    sys.exit(main())
