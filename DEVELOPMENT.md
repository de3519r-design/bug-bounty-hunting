# Development

- Python standard library only; keep it that way unless a dependency is
  justified in the PR.
- Layout: core/ (engine), modules/ (research), tools/adapters/, scripts/
  (operator entry points), integrations/, templates/, tests/.
- Style: argv lists for subprocesses (never shell strings), explicit exit
  codes, refusals as exceptions with reasons, structured logs.
- Before finishing a change: `bash scripts/run_tests.sh`,
  `bash scripts/security_audit.sh`, update docs/FEATURE-MATRIX.md and
  docs/IMPLEMENTATION-STATUS.md if status changed.
