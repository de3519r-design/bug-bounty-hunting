# Roadmap

## Implemented (tested)
- Policy gate + measured rate model (hunt.sh, core/permissions.py)
- Finding lifecycle + validation/FP engine, evidence store, reporting
- Core engine: registry, orchestrator, config, DB
- Recon/API/authz/business-logic/vuln-analysis modules (analysis scope)
- 15 tool adapters with honest statuses; bbx CLI; full local test suites

## In progress
- GitHub CI: workflow file committed; first remote run not yet observed.

## Planned
- Nuclei template pack management (adapter is LIMITED without templates)
- Deeper GraphQL analysis helpers in modules/api_research

## Blocked (environment, not code)
- katana crawling — binary hangs in this sandbox (incident #7)
- naabu scanning — raw sockets unavailable in this sandbox
- subfinder live enumeration — egress blocks its sources (incident #4)
- OpenCode integration — binary absent on this machine; documented only
