# Testing

Run everything:

    bash scripts/run_tests.sh

The runner executes, in order: the pre-expansion suite
(`tests/test_repo.py`, 17 tests incl. the P0 rate-model evidence), unit
tests (core, modules, validation, evidence), integration tests (mock-server
recon, DB + backup/restore), security gate tests, the acceptance workflow,
and the regression wrapper. It exits non-zero if anything fails; no test is
disabled to go green.

Rules for new tests:
- Localhost, fixtures, or temp dirs only. Zero external traffic.
- Negative tests are first-class: gate refusals, VERIFIED-without-evidence,
  duplicates, secret redaction, out-of-scope rejection.
- A feature without a test is not done (see docs/FEATURE-MATRIX.md).
