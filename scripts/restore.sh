#!/usr/bin/env bash
# restore.sh — restore the newest DB backup after integrity check. Usage: restore.sh [backup-file]
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$(ls -t "$REPO"/backups/research-*.db 2>/dev/null | head -1)}"
[ -n "$B" ] || { echo "no backup found"; exit 1; }
python3 "$REPO/scripts/management/restore_manager.py" --backup "$B" --db "$REPO/data/research.db"
