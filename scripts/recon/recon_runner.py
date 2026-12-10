#!/usr/bin/env python3
"""recon_runner.py — plan (and optionally run, gated) a recon pass for a program.

Usage: recon_runner.py --program-config <cfg.json> --scope-file <scope.txt> [--execute]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.config import load_config
from core.scope import filter_scope, load_exclusions
from core import permissions
from core.exceptions import PolicyDenied

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--program-config", required=True)
    ap.add_argument("--scope-file", required=True)
    ap.add_argument("--execute", action="store_true",
                    help="actually run httpx probing (default: plan only)")
    args = ap.parse_args()
    with open(args.program_config, encoding="utf-8") as fh:
        cfg = json.load(fh)
    with open(args.scope_file, encoding="utf-8") as fh:
        hosts = [l.strip() for l in fh if l.strip()]
    inside, outside = filter_scope(hosts, cfg, load_exclusions(cfg))
    plan = {"program": cfg.get("program_id"), "in_scope": inside,
            "out_of_scope": outside, "execute": args.execute}
    if not args.execute:
        print(json.dumps({**plan, "mode": "plan-only"}, indent=2))
        return 0
    try:
        gate = permissions.check(cfg, "httpx", "HTTP requests")
    except PolicyDenied as e:
        print("REFUSED: %s" % e); return 2
    from modules.reconnaissance import probe_http
    results = []
    for h in inside:
        results.append(probe_http("https://" + h, user_agent=gate.user_agent))
    print(json.dumps({**plan, "results": results}, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
