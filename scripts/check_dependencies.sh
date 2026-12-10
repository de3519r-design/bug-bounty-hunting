#!/usr/bin/env bash
# check_dependencies.sh — verify python >= 3.10 and every tool binary's presence.
set -u
python3 - <<'PY'
import sys
sys.exit(0 if sys.version_info >= (3, 10) else 1)
PY
[ $? -eq 0 ] && echo "OK   python >= 3.10" || { echo "FAIL python >= 3.10"; exit 1; }
python3 "$(dirname "$0")/management/tool_manager.py"
