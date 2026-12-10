# Changelog

## 2.2.0 — 2026-12-10 (depth build)
- modules/graphql (new): introspection parsing, schema/operation
  inventory, sensitive-field identification, query depth & complexity
  analysis with fragment expansion, error-payload review, authorization
  test-case generation. 21 tests.
- modules/api_research 1.1.0: detailed OpenAPI parsing, spec version
  diff, endpoint relationships, parameter classification, authorization
  boundary matrix, mass-assignment candidates, endpoint prioritisation,
  Markdown doc rendering. 14 tests.
- modules/authz 1.1.0: IDOR/BFLA test-case generation, tenant-isolation
  cases, session-state review, ownership-transition cases — all
  canary-only by construction. modules/business_logic 1.1.0:
  sequence-bypass derivation from the state model, cross-account
  workflow scenarios. 13 tests.
- modules/correlation (new): finding relationship graph, clusters,
  duplicate suppression, attack-path hypotheses. Correlation never
  assigns or raises severity (proven by test) and confidence is capped
  without human validation. 13 tests.
- dashboard/ (new): local read-only research dashboard (127.0.0.1,
  token-gated, column whitelist) over the XEIRAN DB + tool health.
  11 tests.
- integrations/xeiran/bbx.py: `plan program` (dependency-ordered stages
  with per-stage XEIRAN gate status; refuses unverified programs with
  exit 2) and `research summary`. 8 tests.
- tests/unit/test_scripts.py: every one of the 53 scripts is now covered
  (compile, --help, usage-error exit codes, bash -n). 5 tests.
- tools/adapters: katana, naabu, subfinder, nuclei statuses re-verified
  against live localhost mocks on 2026-12-10; notes in base.py updated
  with the fresh evidence. Health: 11 PASS / 2 LIMITED / 2 UNAVAILABLE.
- Suite total: 192 PASS, 0 failures (baseline v2.1.0 re-run first: 107).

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
