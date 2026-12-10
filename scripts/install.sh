#!/usr/bin/env bash
# install.sh (scripts/) — delegates to the repo-root installer, which is
# idempotent and downloads nothing. Kept as a stable entry point.
set -eu
exec bash "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/install.sh" "$@"
