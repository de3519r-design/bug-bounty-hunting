#!/usr/bin/env python3
"""program_manager.py — list/validate program configs and show readiness facts.

Usage: program_manager.py --programs-dir ~/workspace/bugbounty/programs list|validate
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.config import validate_program_config
from modules.intelligence import config_fingerprint

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--programs-dir", required=True)
    ap.add_argument("cmd", choices=["list", "validate"])
    args = ap.parse_args()
    d = os.path.expanduser(args.programs_dir)
    files = sorted(f for f in os.listdir(d) if f.endswith(".json"))
    out = []
    for f in files:
        path = os.path.join(d, f)
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        entry = {"file": f, "program_id": cfg.get("program_id"),
                 "verification_status": cfg.get("verification_status"),
                 "rate_cap": cfg.get("rate_limit_rps_per_host"),
                 "sha256": config_fingerprint(path)[:16]}
        if args.cmd == "validate":
            entry["problems"] = validate_program_config(cfg)
        out.append(entry)
    print(json.dumps(out, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
