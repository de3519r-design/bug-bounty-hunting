# Changelog

## 2.1.0 — 2026-12-10 (framework expansion)
- core/: config manager, structured redacting logger, module registry,
  orchestrator (checkpoints, retry/backoff, exit-code-verified status),
  scope matcher, policy gate bridge to XEIRAN registry, SQLite research DB.
- modules/: reconnaissance, api_research, authz, business_logic,
  vuln_analysis, validation, evidence, reporting, intelligence.
- tools/adapters/: adapters for all 15 tools with GatePass enforcement and
  honest sandbox statuses.
- scripts/: full library (recon, analysis, validation, reporting,
  management, xeiran) + doctor/run_tests/security_audit/backup/restore.
- integrations/xeiran/bbx.py CLI; templates (reports, evidence, workflows);
  database schema mirroring XEIRAN research tables; expanded test suites
  (unit/integration/security/regression/acceptance) — all local.

## 2.0.0 — 2026-12-10
- SKILL.md v2.0.0 critical-research framework; hunt.sh P0 policy gate with
  measured rate model; per-program configs; lib/ validation + reporting.

## 1.0.0 — 2026-12-10
- Initial guarded pipeline (hunt.sh), SKILL.md, MIT license.
