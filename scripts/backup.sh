#!/usr/bin/env bash
# backup.sh — back up repo-local data (research DB + evidence) to backups/.
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$REPO/backups"
python3 "$REPO/scripts/management/backup_manager.py" --db "$REPO/data/research.db" --out "$REPO/backups"
