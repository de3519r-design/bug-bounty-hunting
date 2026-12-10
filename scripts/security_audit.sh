#!/usr/bin/env bash
# security_audit.sh — secret scan (gitleaks) + gate spot-checks over the repo tree.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GITLEAKS="$HOME/workspace/bugbounty/tools/bin/gitleaks"
fail=0
if [ -x "$GITLEAKS" ]; then
  "$GITLEAKS" detect --source "$REPO" --no-git -v || fail=1
else
  echo "FAIL gitleaks binary missing"; fail=1
fi
grep -RInE "AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY" \
  --exclude-dir=.git "$REPO" && fail=1 || echo "OK   no obvious secret patterns in tree"
exit "$fail"
