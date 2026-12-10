#!/usr/bin/env python3
"""tool_manager.py — adapter health report for all 15 tools.

Usage: tool_manager.py [--json]
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from tools.adapters.registry import health_report

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    report = health_report()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, info in report.items():
            print("%-12s %-11s %s" % (name, info["status"], info["version"] or info["note"]))
    return 0
if __name__ == "__main__":
    sys.exit(main())
