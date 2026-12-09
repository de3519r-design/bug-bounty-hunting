# Contributing

1. Every module/script ships with: implementation, docstring + --help,
   input validation, exit codes, a test, and documentation.
2. No empty or dummy files. No feature is "done" without a passing test.
3. Active techniques go through the policy gate — no exceptions, no flags.
4. Run `bash scripts/run_tests.sh` and `bash scripts/security_audit.sh`
   before proposing a change.
5. Keep research data, host inventories, and credentials out of the repo.
