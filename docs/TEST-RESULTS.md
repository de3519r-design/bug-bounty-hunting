# Test results — framework expansion run

Date: 2026-12-10. Command: `bash scripts/run_tests.sh` (exit code 0,
"SUITE: ALL PASS"). All targets localhost/fixtures/temp dirs; zero external
traffic.

| Suite | Result |
|---|---|
| tests/test_repo.py (pre-expansion suite) | 17/17 PASS (0 failed, 0 skipped) |
| tests/unit/test_core.py | 16/16 PASS |
| tests/unit/test_modules.py | 22/22 PASS |
| tests/unit/test_validation.py | 12/12 PASS |
| tests/unit/test_evidence.py | 9/9 PASS |
| tests/integration/test_recon_mock.py | 4/4 PASS |
| tests/integration/test_db.py | 7/7 PASS |
| tests/security/test_gates.py | 12/12 PASS |
| tests/acceptance/test_workflow.py | 4/4 PASS |
| tests/regression/test_regression.py | 4/4 PASS (re-executes the legacy suite inside) |

Total recorded PASS results across the run: **107**. Failures: **0**.
Skipped: **0**.

## Failures found and fixed during this build (not hidden)

1. `modules/evidence` redaction missed a bare `token:` key — pattern
   extended; regression covered by tests/unit/test_evidence.py (9/9).
2. Adapter version flags mismatched the proven lib/recon_check.py table
   (single-dash ProjectDiscovery flags, sqlmap `--version`) — corrected;
   adapter health report now completes in ~12 s with real versions.
3. `core/orchestrator.py` checkpoint save raced under parallel task
   completion (shared tmp path, FileNotFoundError) — fixed with a lock +
   unique tmp names; logged as XEIRAN incident #10; test_core passes
   16/16 in three consecutive runs.
4. `core/scope.py` matched internal-looking `*.corp.*` hosts via wildcard —
   now refused unless named exactly in scope_roots (P0 host-audit
   decision); covered by new unit tests.

## Security audit

`bash scripts/security_audit.sh` — exit 0. gitleaks over the full tree:
**no leaks found** (~499 KB scanned). Pattern grep for AWS/GitHub/private
key shapes: clean.

## Tool health (adapters, measured this run)

WORKING: httpx, ffuf, dalfox, sqlmap, gitleaks, trufflehog, trivy, amass,
kiterunner, semgrep, wafw00f. LIMITED: subfinder (egress), nuclei
(0 templates). UNAVAILABLE: katana (hangs), naabu (raw sockets).
