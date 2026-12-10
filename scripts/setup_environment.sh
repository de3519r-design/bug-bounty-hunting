#!/usr/bin/env bash
# setup_environment.sh — create local data dirs and the research DB. Idempotent.
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$REPO/data/evidence" "$REPO/backups" "$REPO/tests/logs"
python3 "$REPO/scripts/management/database_migrator.py" --db "$REPO/data/research.db"
echo "environment ready"
