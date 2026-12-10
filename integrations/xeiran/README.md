# XEIRAN integration

XEIRAN is the autonomous workforce runtime on this machine (SQLite-backed
CLI at `~/workspace/xeiran/core/xeiran.py`). This framework integrates with
it at four real points:

1. **Skill registration** — `bug-bounty-hunting` v2.0.0 and
   `critical-vulnerability-hunting` v1.0.0 are registered in XEIRAN's skill
   registry (verify: `python3 scripts/xeiran/skill_checker.py`).
2. **Permission registry** — `hunt.sh` and `core/permissions.py` consult
   `xeiran.py research permission check --program P --technique T`; only an
   explicit `ALLOWED` verdict passes. Default is DENIED.
3. **Finding registry bridge** — `scripts/xeiran/task_bridge.py` mirrors a
   finding into XEIRAN's research registry (XEIRAN stays the system of
   record; the repo-local DB in `core/db.py` mirrors its schema).
4. **Coverage/state** — `bbx research status <program>` and
   `scripts/xeiran/research_state_sync.py` read XEIRAN coverage.

The `bbx` CLI (`integrations/xeiran/bbx.py`) exposes the operator surface:
doctor, programs list, scope check, tools check, recon plan, research
status, research summary, plan program, findings list, finding validate,
report generate, tests run.
`research status` is adapter-thin (a typed pass-through to the XEIRAN CLI);
the rest are full implementations in this repo.

Health check: `python3 scripts/xeiran/integration_health.py`.
