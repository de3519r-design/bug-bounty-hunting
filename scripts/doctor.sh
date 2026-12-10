#!/usr/bin/env bash
# doctor.sh — environment diagnosis: python, bash, configs, tools, XEIRAN.
# Exit 0 = healthy, 1 = problems found (listed, never hidden).
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail=0
check() { if "$@" >/dev/null 2>&1; then echo "OK   $*"; else echo "FAIL $*"; fail=1; fi }
check python3 --version
check bash --version
check python3 -m py_compile "$REPO/core/config.py" "$REPO/core/orchestrator.py" "$REPO/lib/validate.py"
check python3 "$REPO/scripts/management/tool_manager.py" --json
check python3 "$HOME/workspace/xeiran/core/xeiran.py" --help
for cfg in default tools rate-limits severity logging program-template; do
  check python3 -m json.tool "$REPO/config/$cfg.json"
done
[ "$fail" = 0 ] && echo "DOCTOR: healthy" || echo "DOCTOR: problems found above"
exit "$fail"
