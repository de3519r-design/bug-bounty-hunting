# Roadmap

## Implemented (tested)
- Policy gate + measured rate model (hunt.sh, core/permissions.py)
- Finding lifecycle + validation/FP engine, evidence store, reporting
- Core engine: registry, orchestrator, config, DB
- Recon/API/authz/business-logic/vuln-analysis modules (analysis scope)
- 15 tool adapters with honest statuses; bbx CLI; full local test suites

## In progress
- GitHub CI: workflow file committed; first remote run not yet observed.

## Done in 2.2.0 (2026-12-10)
- GraphQL engine as its own module (introspection, query analysis,
  authorization test cases) — supersedes the "deeper helpers" plan.
- Advanced API research: spec diffing, boundary matrices, prioritisation.
- Correlation engine with no-auto-severity guarantees.
- Local read-only dashboard; bbx plan/summary; full script test coverage.
- Adapter statuses re-verified with fresh localhost evidence.

## Planned
- Nuclei template pack management (adapter is LIMITED without templates;
  the official update flow delivers 0 files through this sandbox's
  egress — needs an environment where the download completes)

## Blocked (environment, not code)
- katana crawling — binary hangs in this sandbox (incident #7)
- naabu scanning — raw sockets unavailable in this sandbox
- subfinder live enumeration — egress blocks its sources (incident #4)
- OpenCode integration — binary absent on this machine; documented only
