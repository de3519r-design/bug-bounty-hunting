#!/usr/bin/env python3
"""scope_matcher.py — check hosts against a program config's scope + exclusions.

Usage: scope_matcher.py --program-config cfg.json host1 [host2 ...]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.scope import host_in_scope, load_exclusions

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--program-config", required=True)
    ap.add_argument("hosts", nargs="+")
    args = ap.parse_args()
    with open(args.program_config, encoding="utf-8") as fh:
        cfg = json.load(fh)
    excl = load_exclusions(cfg)
    out = {h: host_in_scope(h, cfg, excl) for h in args.hosts}
    print(json.dumps(out, indent=2))
    return 0 if all(out.values()) else 2

if __name__ == "__main__":
    sys.exit(main())
