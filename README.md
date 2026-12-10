# bug-bounty-hunting

A scope-gated bug bounty **research framework**: gated reconnaissance,
modular analysis, a strict validation engine that refuses to call scanner
output a finding, structured evidence storage, and professional reporting —
integrated with the XEIRAN autonomous workforce runtime.

It is not an auto-exploiter and it makes no income promises. Every active
technique passes a policy gate first; the default answer is **DENIED**.

## Core capabilities

- **Policy gate (default deny)** — per-program configs verified from the
  official policy, XEIRAN permission-registry check per technique, scope +
  exclusion validation, per-program User-Agent and rate cap. Null cap or
  missing identifier = fail closed. (`core/permissions.py`, `hunt.sh`)
- **Measured rate limiting** — tool token-bucket bursts were measured
  against a local mock (worst 1-second window 4 <= cap 5 after burst
  compensation); the model is enforced by `hunt.sh` and evidenced in the
  P0 acceptance report.
- **Reconnaissance engine** — DNS, HTTP probing, fingerprinting, endpoint
  normalisation/dedupe, JS endpoint extraction, scope matching.
  (`modules/reconnaissance`)
- **API research** — OpenAPI parsing, endpoint inventory, auth-scheme
  analysis, BOLA candidate selection; v1.1.0 adds spec version diffing,
  endpoint relationships, parameter classification, authorization
  boundary matrices, mass-assignment candidates and prioritisation.
  (`modules/api_research`)
- **GraphQL engine** — introspection parsing, schema and operation
  inventory, sensitive-field identification, query depth/complexity
  analysis, error-payload review, authorization test-case generation.
  (`modules/graphql`)
- **AuthN/AuthZ research** — JWT configuration analysis (no cracking),
  OAuth/reset checklists, role & ownership matrices, cross-account test
  cases for program-issued accounts only; v1.1.0 adds IDOR/BFLA case
  generation, tenant-isolation cases and session-state review.
  (`modules/authz`)
- **Business-logic framework** — workflow/state modelling, illegal
  transition enumeration, hypothesis tracking; v1.1.0 derives
  sequence-bypass cases from the state model and generates cross-account
  workflow scenarios. (`modules/business_logic`)
- **Correlation engine** — relates findings (shared asset, endpoint,
  auth dependency, declared chains), suppresses duplicates and drafts
  attack-path hypotheses. It never assigns or raises severity, and its
  confidence is capped without human validation. (`modules/correlation`)
- **Research dashboard** — optional local read-only dashboard over the
  XEIRAN research DB (127.0.0.1, token-gated, column-whitelisted).
  The CLI stays primary. (`dashboard/`)
- **Vulnerability analysis** — analysis-form modules for the standard web
  categories on data the researcher already holds; no destructive payloads.
  (`modules/vuln_analysis`)
- **Validation & FP engine** — 13-state finding lifecycle; VERIFIED is
  refused without inspectable evidence, reproduction steps, demonstrated
  impact, in-scope asset, and `scanner_only == false`. (`lib/validate.py`,
  `modules/validation`)
- **Evidence store** — sanitised (secret-redacted) storage with SHA-256
  integrity hashes. (`modules/evidence`)
- **Reporting** — Markdown/JSON/CSV/HTML from VERIFIED findings only;
  CVSS/bounty printed only when recorded, never invented. (`lib/report.py`,
  `modules/reporting`)
- **Tool adapters** — 15 tools behind one contract; active adapters refuse
  to run without a GatePass. Honest statuses: katana and naabu UNAVAILABLE
  in this sandbox, subfinder and nuclei LIMITED. (`tools/adapters`)
- **Orchestration** — task queue with unique IDs, timeouts, retry/backoff,
  checkpoints, concurrency cap, exit-code-verified status. (`core/orchestrator.py`)

## Feature matrix (summary)

Full matrix with tests per feature: [docs/FEATURE-MATRIX.md](docs/FEATURE-MATRIX.md).
Implementation status incl. gaps: [docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md).

## Installation

    git clone https://github.com/de3519r-design/bug-bounty-hunting
    cd bug-bounty-hunting
    bash install.sh        # idempotent, downloads nothing, no API keys

See [INSTALLATION.md](INSTALLATION.md) and [QUICKSTART.md](QUICKSTART.md).

## CLI examples

    python3 integrations/xeiran/bbx.py doctor
    python3 integrations/xeiran/bbx.py tools check
    python3 integrations/xeiran/bbx.py programs list
    python3 integrations/xeiran/bbx.py scope check <program.json> host1 host2
    python3 integrations/xeiran/bbx.py recon plan <program.json> <scope.txt>
    python3 integrations/xeiran/bbx.py finding validate examples/finding.json
    ./hunt.sh --program <id> --scope-file <scope.txt> --program-rules-checked --execute

## Security restrictions

Authorised testing only, within a verified program's scope, through the
gate. No DoS, brute force, other users' data, secret reuse, out-of-scope
testing, or auth bypass. See [SECURITY.md](SECURITY.md).

## Testing

    bash scripts/run_tests.sh   # 10 suites, all local (localhost/fixtures)

Latest results: [docs/TEST-RESULTS.md](docs/TEST-RESULTS.md).

## Documentation index

[ARCHITECTURE.md](ARCHITECTURE.md) · [CONFIGURATION.md](CONFIGURATION.md) ·
[TESTING.md](TESTING.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md) ·
[FAQ.md](FAQ.md) · [ROADMAP.md](ROADMAP.md) ·
[DEVELOPMENT.md](DEVELOPMENT.md) · per-module READMEs under `modules/`.

## Current implementation status

Framework expansion v2.1.0 (2026-12-10): all suites pass locally
(107 recorded PASS results across 10 suites, incl. the legacy 17/17).
Known limits are stated, not hidden: katana/naabu unavailable in this
sandbox, subfinder egress-limited, nuclei without templates, OpenCode
integration documented-only (binary absent). Details:
[docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 dee xeirann.
