#!/usr/bin/env python3
"""authorization_matrix.py — build role/permission and ownership matrices from a JSON spec.

Usage: authorization_matrix.py matrix-spec.json
Exit codes: 0 = ok, 1 = error, 2 = refused by a gate.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from modules.authz import role_matrix, ownership_cases, privilege_diff

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("spec", help="JSON: {roles, actions, grants:[[role,action],...], objects:[{id,owner}], accounts:[]}")
    args = ap.parse_args()
    with open(args.spec, encoding="utf-8") as fh:
        spec = json.load(fh)
    grants = {(r, a): True for r, a in spec.get("grants", [])}
    matrix = role_matrix(spec["roles"], spec["actions"], grants)
    out = {"matrix": matrix}
    if spec.get("objects") and spec.get("accounts"):
        out["ownership_cases"] = ownership_cases(spec["objects"], spec["accounts"])
    print(json.dumps(out, indent=2))
    return 0
if __name__ == "__main__":
    sys.exit(main())
