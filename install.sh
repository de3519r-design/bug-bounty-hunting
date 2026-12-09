#!/usr/bin/env bash
# install.sh — verify the bug-bounty-hunting kit layout on this machine.
#
# This script is deliberately boring: it installs nothing, downloads
# nothing, asks for no API key, uses no sudo, and changes no system state.
# The kit is a set of documents, a guarded shell pipeline, and three
# standard-library Python tools. "Installing" it means checking that the
# layout is intact and the interpreters exist.
#
# Idempotent: run it as many times as you like; it only reads.
set -u

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAIL=0

say()  { printf '%s\n' "$*"; }
ok()   { printf 'OK    %s\n' "$*"; }
miss() { printf 'MISS  %s\n' "$*"; FAIL=1; }

say "bug-bounty-hunting kit check in: $KIT_DIR"

# Interpreters -------------------------------------------------------------
if command -v python3 >/dev/null 2>&1; then
  ok "python3: $(python3 --version 2>&1)"
else
  miss "python3 not found (needed for lib/*.py)"
fi
if command -v bash >/dev/null 2>&1; then
  ok "bash: $(bash --version | head -1)"
else
  miss "bash not found (needed for hunt.sh)"
fi

# Kit files ----------------------------------------------------------------
for f in README.md LICENSE SKILL.md SKILL-critical.md hunt.sh \
         lib/validate.py lib/report.py lib/recon_check.py \
         tests/test_repo.py examples/scope.txt \
         examples/program-config.json examples/finding.json; do
  if [ -f "$KIT_DIR/$f" ]; then ok "file present: $f"; else miss "file missing: $f"; fi
done

# Optional external toolset (not part of this repo) ------------------------
BIN_DIR="${BB_TOOLS_BIN:-$HOME/workspace/bugbounty/tools/bin}"
if [ -d "$BIN_DIR" ]; then
  n=0
  for t in nuclei subfinder httpx katana naabu ffuf dalfox gitleaks \
           trufflehog trivy amass kr semgrep wafw00f; do
    [ -x "$BIN_DIR/$t" ] && n=$((n+1))
  done
  ok "external toolset: $n/14 binaries executable in $BIN_DIR (sqlmap lives alongside, checked by lib/recon_check.py)"
else
  say "NOTE  external toolset not found at $BIN_DIR — hunt.sh and"
  say "      lib/recon_check.py need it; the documents and lib/ tools do not."
fi

if [ "$FAIL" -eq 0 ]; then
  say "RESULT: kit layout OK"
else
  say "RESULT: kit layout INCOMPLETE (see MISS lines above)"
fi
exit "$FAIL"
