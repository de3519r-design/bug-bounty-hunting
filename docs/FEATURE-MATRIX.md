# Feature matrix

| Feature | Implementation | Test evidence | Status |
|---|---|---|---|
| Policy gate (default deny) | core/permissions.py, hunt.sh P0 gate | tests/security/test_gates.py 12/12; P0 suite 11/11 | WORKING |
| Rate-limit enforcement | hunt.sh measured burst model | P0 evidence (worst window 4 <= cap 5); test_repo.py | WORKING |
| Scope matching + exclusions | core/scope.py | unit/test_core (incl. internal-looking rule) | WORKING |
| Module registry | core/registry.py | unit/test_core | WORKING |
| Orchestrator | core/orchestrator.py | unit/test_core (exit codes, checkpoint, race fix) | WORKING |
| Config management | core/config.py + config/*.json | unit/test_core; scripts/validate_config.sh | WORKING |
| Structured logging + redaction | core/logging_setup.py | unit/test_evidence (redaction), log format used by orchestrator | WORKING |
| Research DB + migrations | core/db.py + database/schema.sql | integration/test_db 7/7 (incl. backup reopen) | WORKING |
| Recon: DNS/HTTP/fingerprint/endpoints/JS | modules/reconnaissance | unit/test_modules; integration/test_recon_mock | WORKING |
| API research (OpenAPI, BOLA candidates) | modules/api_research | unit/test_modules | WORKING |
| JWT analysis, matrices, ownership cases | modules/authz | unit/test_modules | WORKING |
| Business-logic modelling | modules/business_logic | unit/test_modules | WORKING |
| Vuln analysis (headers/disclosure/redirect/sinks) | modules/vuln_analysis | unit/test_modules | WORKING (analysis scope) |
| Validation + FP engine | lib/validate.py, modules/validation | unit/test_validation; security/test_gates | WORKING |
| Evidence store (redact + hash) | modules/evidence | unit/test_evidence 9/9 | WORKING |
| Reporting MD/JSON/CSV/HTML | lib/report.py, modules/reporting | unit/test_validation; acceptance | WORKING |
| Program intelligence | modules/intelligence | unit/test_modules | WORKING |
| Tool adapters x15 | tools/adapters/ | adapter health run; security/test_gates (gate refusal) | WORKING with honest per-tool statuses |
| Script library (40+ scripts) | scripts/ | --help/CLI exercised; suite + smoke runs | WORKING |
| bbx CLI | integrations/xeiran/bbx.py | smoke: doctor/programs/scope/tools | WORKING |
| XEIRAN integration | scripts/xeiran/, core/permissions bridge | integration_health.py all true; skill_loader_test rc=0 | WORKING |
| OpenCode integration | integrations/opencode/README.md | binary absent — not testable | DOCUMENTED ONLY |
| CI workflow | .github/workflows/ci.yml | file present; not yet run remotely | UNVERIFIED REMOTELY |
