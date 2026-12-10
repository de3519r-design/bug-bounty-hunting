#!/usr/bin/env bash
# generate_report.sh — report for a VERIFIED finding. Usage: generate_report.sh finding.json out.md out.json
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 "$REPO/scripts/reporting/report_generator.py" "$1" --out-md "$2" --out-json "$3"
