#!/usr/bin/env bash
# export_findings.sh — export findings from the research DB as JSON.
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 "$REPO/scripts/reporting/json_exporter.py" --db "$REPO/data/research.db" "$@"
