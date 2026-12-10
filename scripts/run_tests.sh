#!/usr/bin/env bash
# run_tests.sh — the full local suite. Exits non-zero on ANY failure.
# All targets are localhost/fixtures. No external traffic.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
fail=0
for t in tests/test_repo.py tests/unit/test_core.py tests/unit/test_modules.py \
         tests/unit/test_graphql.py tests/unit/test_api_research.py \
         tests/unit/test_authz_logic.py tests/unit/test_correlation.py \
         tests/unit/test_scripts.py tests/unit/test_dashboard.py \
         tests/unit/test_bbx_plan.py \
         tests/unit/test_validation.py tests/unit/test_evidence.py \
         tests/integration/test_recon_mock.py tests/integration/test_db.py \
         tests/security/test_gates.py tests/acceptance/test_workflow.py \
         tests/regression/test_regression.py; do
  echo "=== $t ==="
  python3 "$t" || fail=1
done
[ "$fail" = 0 ] && echo "SUITE: ALL PASS" || echo "SUITE: FAILURES PRESENT"
exit "$fail"
