# Module: intelligence

**Purpose.** Program intelligence and policy management support: the
8-point program readiness checklist, config fingerprinting, key-level
config diffs for policy/scope change tracking, and policy-age computation
for revalidation warnings.

**Principles enforced elsewhere, summarised here.** Default deny; no global
User-Agent across programs; recon results are never automatically in scope;
every program config is verified separately (see `core/permissions.py` and
the P0 gate in `hunt.sh`).

**Tests.** `tests/unit/test_modules.py` (readiness, diff, age).
