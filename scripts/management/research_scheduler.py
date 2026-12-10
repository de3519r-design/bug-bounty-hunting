#!/usr/bin/env python3
"""research_scheduler.py — print the gated execution plan for a program (what WOULD run, in order). Planning only; execution stays with hunt.sh / gated runners.

Usage: research_scheduler.py --program-config cfg.json --scope-file scope.txt
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.scope import filter_scope, load_exclusions
from core.config import validate_program_config

STAGES = [("subfinder", "passive research"), ("httpx", "HTTP requests"), ("nuclei", "automated vulnerability scanning")]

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
    plan = []
    for tool, technique in STAGES:
        allowed = tool in cfg.get("allowed_tools", []) and technique in cfg.get("allowed_techniques", [])
        plan.append({"stage": tool, "technique": technique,
                     "allowed_by_config": allowed,
                     "note": "" if allowed else "skipped: not allowed by program config"})
    print(json.dumps({"program": cfg.get("program_id"),
                      "config_problems": validate_program_config(cfg),
                      "in_scope_hosts": len(inside), "rejected_hosts": outside,
                      "stages": plan}, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
