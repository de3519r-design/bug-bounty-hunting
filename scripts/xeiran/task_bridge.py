#!/usr/bin/env python3
"""task_bridge.py — mirror a framework finding into the XEIRAN research registry (XEIRAN stays system of record).

Usage: task_bridge.py finding.json [--db path]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import subprocess
XEIRAN = os.path.expanduser("~/workspace/xeiran/core/xeiran.py")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("finding")
    ap.add_argument("--db")
    args = ap.parse_args()
    with open(args.finding, encoding="utf-8") as fh:
        rec = json.load(fh)
    env = dict(os.environ)
    if args.db: env["XEIRAN_DB"] = args.db
    p = subprocess.run([sys.executable, XEIRAN, "research", "finding", "add",
                        "--program", rec["program"], "--asset", rec["asset"],
                        "--title", rec["title"],
                        "--severity", rec.get("severity", "not assessed")],
                       capture_output=True, text=True, timeout=30, env=env)
    print((p.stdout or "") + (p.stderr or ""))
    return p.returncode
if __name__ == "__main__":
    sys.exit(main())
