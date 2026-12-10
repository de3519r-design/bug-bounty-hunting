#!/usr/bin/env bash
# cleanup.sh — remove generated caches/logs inside the repo (never research data or DBs).
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
find "$REPO" -name __pycache__ -type d -prune -exec rm -rf {} +
rm -f "$REPO"/tests/logs/*.tmp
echo "cleanup done (data/, backups/, evidence untouched)"
