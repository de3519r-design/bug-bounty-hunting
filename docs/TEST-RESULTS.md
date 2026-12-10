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

---

# Test results — v2.2.0 depth build

Date: 2026-12-10. The v2.1.0 baseline was re-run BEFORE any change and
reproduced exactly (107 PASS, "SUITE: ALL PASS"). All v2.2.0 work is
fixture/localhost/temp-dir only; zero external traffic except the two
documented tool-health probes below.

| Suite | Result |
|---|---|
| tests/unit/test_graphql.py (new) | 21/21 PASS |
| tests/unit/test_api_research.py (new) | 14/14 PASS |
| tests/unit/test_authz_logic.py (new) | 13/13 PASS |
| tests/unit/test_correlation.py (new) | 13/13 PASS |
| tests/unit/test_scripts.py (new — covers all 53 scripts) | 5/5 PASS |
| tests/unit/test_dashboard.py (new) | 11/11 PASS |
| tests/unit/test_bbx_plan.py (new) | 8/8 PASS |
| All v2.1.0 suites | unchanged, still passing |

Total recorded PASS results: **192**. Failures: **0**. Skipped: **0**.

## Failures found and fixed during this build (not hidden)

1. `modules/graphql` tokeniser regex: a GraphQL block-string pattern
   terminated its own Python literal — rewritten with escaped quotes;
   suite green after.
2. `modules/api_research.endpoint_relationships` classified
   `/orders/{id}/items` as a collection; the rule now treats any path
   with a templated segment as item-addressing. Regression in
   test_api_research.
3. `modules/correlation` chain maximality dropped only prefixes; a
   suffix path (`f2→f3` inside `f1→f2→f3`) survived as a duplicate
   hypothesis — the filter now removes any contiguous subsequence.
4. Dashboard login test followed the 303 redirect and lost the cookie —
   a test-harness artifact, fixed with a no-redirect opener; the server
   was behaving correctly (303 + HMAC cookie).
5. `scripts/validation/finding_validator.py` exits 1 (not argparse's 2)
   on bad flags — by design: it forwards argv to lib/validate.py and
   propagates that engine's exit code. Documented and tested as such in
   test_scripts.py rather than silently normalised.

## Adapter re-verification (2026-12-10, fresh evidence)

- katana: 40 s against a verified-live localhost mock → 0 URLs, no
  output. UNAVAILABLE stands (incident #7).
- naabu: connect scan (`-s c`) against the same live port → no output
  in 30 s. UNAVAILABLE stands, reason sharpened.
- subfinder: `example.com` run completes in ~12 ms with 0 results —
  sources unreachable through the egress. LIMITED stands (incident #4).
- nuclei: `-update-templates` reaches the version check (latest
  v10.5.4) but delivers 0 template files; the templates repo has no
  release asset to fetch instead. LIMITED stands, reason documented.
- Full health run: 11 PASS / 2 LIMITED / 2 UNAVAILABLE
  (tools/health_checks/health.json).
