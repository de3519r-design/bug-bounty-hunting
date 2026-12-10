#!/usr/bin/env bash
# validate_config.sh — validate all config/*.json and any program configs given as args.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "$REPO" "$@" <<'PY'
import json, os, sys
sys.path.insert(0, sys.argv[1])
from core.config import load_config, validate_program_config
load_config("default"); load_config("tools"); load_config("severity")
print("OK   framework configs load and validate")
for path in sys.argv[2:]:
    with open(path, encoding="utf-8") as fh:
        problems = validate_program_config(json.load(fh))
    print(("OK   " if not problems else "FAIL ") + path + ("; ".join(problems)))
    if problems: sys.exit(1)
PY
