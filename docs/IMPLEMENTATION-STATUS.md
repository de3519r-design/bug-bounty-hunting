# Implementation status — 2026-12-10 (v2.2.0)

## Implemented and tested
Core engine (config, logging, registry, orchestrator, scope, permissions,
DB), eleven research modules (the original nine plus graphql and
correlation), 15 tool adapters, the full script library (all 53 scripts
under test), the bbx CLI (now with `plan program` and `research
summary`), the local research dashboard, templates, DB schema, and 17
test suites (192 PASS results, 0 failures). See FEATURE-MATRIX.md and
TEST-RESULTS.md.

## Partial / limited (stated honestly)
- **nuclei adapter: LIMITED** — binary verified, but no template pack is
  installed in this sandbox, so template scans cannot run here. The
  official `-update-templates` flow was retried 2026-12-10: it reaches
  the version check (v10.5.4) but delivers 0 files through this egress,
  and the templates repo publishes no release asset. Needs an
  environment where the download completes.
- **subfinder adapter: LIMITED** — sandbox egress blocks its passive
  sources (XEIRAN incident #4); real recon uses the CT-log fallback.
- **bbx `research status`** — adapter-thin pass-through to the XEIRAN CLI
  (by design; XEIRAN owns that state). `research summary` reads the
  XEIRAN DB directly and is full.
- **GraphQL query parser** — selection-set grammar only; no schema
  validation of documents, no variable/directive evaluation (documented
  in modules/graphql/README.md).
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
- Nuclei template pack: installation attempted and evidenced (see
  TEST-RESULTS.md v2.2.0 section); blocked by this sandbox's egress, not
  by missing tooling.
