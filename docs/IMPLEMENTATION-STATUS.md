# Implementation status — 2026-12-10

## Implemented and tested
Core engine (config, logging, registry, orchestrator, scope, permissions,
DB), all nine research modules, 15 tool adapters, the full script library,
the bbx CLI, templates, DB schema, and 10 test suites (107 PASS results,
0 failures). See FEATURE-MATRIX.md and TEST-RESULTS.md.

## Partial / limited (stated honestly)
- **nuclei adapter: LIMITED** — binary verified, but no template pack is
  installed in this sandbox, so template scans cannot run here.
- **subfinder adapter: LIMITED** — sandbox egress blocks its passive
  sources (XEIRAN incident #4); real recon uses the CT-log fallback.
- **GraphQL analysis** — endpoint hinting only; no query-level analyser yet.
- **bbx `research status`** — adapter-thin pass-through to the XEIRAN CLI
  (by design; XEIRAN owns that state).
- **HTML reporting** — plain escaped rendering of the Markdown report, not
  a styled theme.

## Blocked / unavailable in this environment
- **katana** — hangs with zero requests even against localhost (incident
  #7); excluded from automated stages, adapter reports UNAVAILABLE.
- **naabu** — raw-socket scanning unavailable in this sandbox.
- **OpenCode integration** — the OpenCode binary is absent on this machine;
  integrations/opencode/ documents the intended integration only.

## Not yet done
- First remote GitHub Actions run of .github/workflows/ci.yml (workflow is
  committed in the tree; its remote status is unverified until it runs).
- Nuclei template-pack management tooling.
