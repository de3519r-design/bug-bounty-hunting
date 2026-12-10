#!/usr/bin/env bash
# update.sh — refresh tool health + rerun the suite after pulling new code.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 "$REPO/scripts/management/tool_manager.py" || exit 1
bash "$REPO/scripts/run_tests.sh"
