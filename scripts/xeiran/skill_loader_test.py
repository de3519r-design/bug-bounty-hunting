#!/usr/bin/env python3
"""skill_loader_test.py — prove XEIRAN can load the skill files: parse SKILL.md frontmatter and check the registry entry.

Usage: skill_loader_test.py
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import subprocess
XEIRAN = os.path.expanduser("~/workspace/xeiran/core/xeiran.py")
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def frontmatter(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if not text.startswith("---"): return {}
    block = text.split("---", 2)[1]
    out = {}
    for line in block.splitlines():
        if ":" in line:
            k, v = line.split(":", 1); out[k.strip()] = v.strip()
    return out

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    args = ap.parse_args()
    fm = frontmatter(os.path.join(REPO, "SKILL.md"))
    p = subprocess.run([sys.executable, XEIRAN, "skill", "list"],
                       capture_output=True, text=True, timeout=30)
    registered = fm.get("version", "") in (p.stdout or "")
    print(json.dumps({"skill_file_frontmatter": fm,
                      "version_registered_in_xeiran": registered}, indent=2))
    return 0 if fm.get("name") and registered else 1
if __name__ == "__main__":
    sys.exit(main())
