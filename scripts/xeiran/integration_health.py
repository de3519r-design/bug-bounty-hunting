#!/usr/bin/env python3
"""integration_health.py — XEIRAN integration health: CLI reachable, research registry answers, skills registered.

Usage: integration_health.py [--db path]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import subprocess
XEIRAN = os.path.expanduser("~/workspace/xeiran/core/xeiran.py")

def call(argv, db=None):
    env = dict(os.environ)
    if db: env["XEIRAN_DB"] = db
    p = subprocess.run([sys.executable, XEIRAN] + argv, capture_output=True,
                       text=True, timeout=30, env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db")
    args = ap.parse_args()
    checks = {}
    rc, out = call(["--help"], args.db); checks["cli"] = rc == 0
    rc, out = call(["skill", "list"], args.db)
    checks["skills"] = rc == 0 and "bug-bounty-hunting" in out
    rc, out = call(["research", "coverage", "get", "--program", "acronis"], args.db)
    checks["research_registry"] = rc == 0
    print(json.dumps({"xeiran": checks, "healthy": all(checks.values())}, indent=2))
    return 0 if all(checks.values()) else 1
if __name__ == "__main__":
    sys.exit(main())
