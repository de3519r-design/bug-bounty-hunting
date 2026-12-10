#!/usr/bin/env python3
"""skill_checker.py — verify the bug-bounty skills are registered in XEIRAN.

Usage: skill_checker.py
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import subprocess
XEIRAN = os.path.expanduser("~/workspace/xeiran/core/xeiran.py")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    args = ap.parse_args()
    p = subprocess.run([sys.executable, XEIRAN, "skill", "list"],
                       capture_output=True, text=True, timeout=30)
    print(p.stdout or p.stderr)
    ok = "bug-bounty-hunting" in (p.stdout or "")
    print(json.dumps({"bug_bounty_hunting_registered": ok}))
    return 0 if ok else 1
if __name__ == "__main__":
    sys.exit(main())
