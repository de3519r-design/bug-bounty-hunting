#!/usr/bin/env python3
"""bbx — XEIRAN-facing CLI adapter for the bug-bounty-hunting framework.

Maps the directive's command surface onto REAL capabilities:

    bbx doctor                      environment + tool health        (full)
    bbx programs list               program configs + validity       (full)
    bbx scope check CFG hosts...    scope/exclusion matching         (full)
    bbx tools check                 adapter health for 15 tools      (full)
    bbx recon plan CFG SCOPE        gated stage plan, nothing runs   (full)
    bbx research status PROGRAM     XEIRAN coverage for a program    (adapter-thin: XEIRAN CLI)
    bbx research summary PROGRAM    coverage + findings + permissions from the XEIRAN DB (full)
    bbx plan program CONFIG         dependency-ordered research plan with per-stage gate status; executes nothing (full)
    bbx findings list [--db]        findings in the repo-local DB    (full)
    bbx finding validate FILE       lifecycle check via lib/validate (full)
    bbx report generate FILE        report for a VERIFIED finding    (full)
    bbx tests run                   the repo test suite              (full)

Exit codes: 0 ok, 1 error, 2 gate refusal.
"""
import argparse, json, os, subprocess, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
XEIRAN = os.path.expanduser("~/workspace/xeiran/core/xeiran.py")
PROGRAMS_DIR = os.path.expanduser("~/workspace/bugbounty/programs")

def run_script(rel, argv):
    return subprocess.call([sys.executable, os.path.join(REPO, rel)] + argv)

def cmd_doctor(a):
    return subprocess.call(["bash", os.path.join(REPO, "scripts", "doctor.sh")])

def cmd_programs(a):
    return run_script("scripts/management/program_manager.py",
                      ["--programs-dir", a.programs_dir, "validate"])

def cmd_scope(a):
    return run_script("scripts/recon/scope_matcher.py",
                      ["--program-config", a.config] + a.hosts)

def cmd_tools(a):
    return run_script("scripts/management/tool_manager.py", ["--json"] if a.json else [])

def cmd_recon_plan(a):
    return run_script("scripts/management/research_scheduler.py",
                      ["--program-config", a.config, "--scope-file", a.scope_file])

def cmd_research_status(a):
    env = dict(os.environ)
    if a.db: env["XEIRAN_DB"] = a.db
    p = subprocess.run([sys.executable, XEIRAN, "research", "coverage", "get",
                        "--program", a.program], capture_output=True, text=True,
                       timeout=30, env=env)
    print((p.stdout or "") + (p.stderr or ""))
    return p.returncode

def _xeiran_db_path(a):
    return getattr(a, "db", None) or os.environ.get(
        "XEIRAN_DB", os.path.expanduser("~/workspace/xeiran/database/xeiran.db"))

def _xeiran_rows(a, sql, params):
    import sqlite3
    path = _xeiran_db_path(a)
    if not os.path.exists(path):
        return None
    db = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    db.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in db.execute(sql, params)]
    except Exception:
        return None
    finally:
        db.close()

# Stage catalogue for `bbx plan program`: (name, modules, technique,
# depends_on, coverage keywords). The plan is advice with gate status —
# running any stage still goes through hunt.sh and the policy gate.
PLAN_STAGES = [
    ("policy-verification", ["intelligence"], None, [],
     ["policy"]),
    ("passive-recon", ["reconnaissance"], "passive research",
     ["policy-verification"], ["recon", "passive", "inventory"]),
    ("surface-inventory", ["api_research", "graphql"], "HTTP requests",
     ["passive-recon"], ["api", "endpoint", "graphql"]),
    ("authorization-review", ["authz", "graphql"], "authentication testing",
     ["surface-inventory"], ["auth", "idor", "bola", "authorization"]),
    ("business-logic-review", ["business_logic"], "manual research",
     ["surface-inventory"], ["business", "logic", "workflow"]),
    ("correlation", ["correlation"], "passive research",
     ["authorization-review", "business-logic-review"], ["correlation"]),
    ("validation", ["validation", "evidence"], "manual research",
     ["correlation"], ["validation", "evidence"]),
    ("reporting", ["reporting"], "manual research",
     ["validation"], ["report"]),
]

def cmd_plan_program(a):
    try:
        with open(a.config) as f:
            cfg = json.load(f)
    except Exception as e:
        print("cannot read program config: %s" % e)
        return 1
    status = cfg.get("verification_status", "")
    if not str(status).startswith("verified"):
        print("GATE REFUSAL: program %s is not verified (status: %s); "
              "no plan is issued for unverified programs"
              % (cfg.get("program_id", "?"), status or "missing"))
        return 2
    program = cfg.get("program_id", "")
    coverage = _xeiran_rows(
        a, "SELECT category, status FROM coverage WHERE program=?",
        (program,)) or []
    permissions = {r["technique"]: r["status"] for r in (
        _xeiran_rows(a, "SELECT technique, status FROM permissions "
                        "WHERE program=?", (program,)) or [])}
    stages = []
    for name, modules, technique, deps, keywords in PLAN_STAGES:
        related = [c for c in coverage
                   if any(k in c["category"].lower() for k in keywords)]
        if related and all(c["status"] == "complete" for c in related):
            cov = "complete"
        elif related:
            cov = ", ".join("%s=%s" % (c["category"], c["status"])
                            for c in related)
        else:
            cov = "untouched"
        gate = "n/a (offline)" if technique is None else \
            permissions.get(technique, "DENIED (unset — default-deny)")
        stages.append({"stage": name, "modules": modules,
                       "technique": technique, "gate": gate,
                       "depends_on": deps, "coverage": cov,
                       "needed": cov != "complete"})
    plan = {"program": program, "verification_status": status,
            "rate_limit_rps_per_host": cfg.get("rate_limit_rps_per_host"),
            "stages": stages,
            "note": "Plan only — nothing was executed. Each stage still "
                    "requires its gate to pass at run time."}
    if a.json:
        print(json.dumps(plan, indent=2))
    else:
        print("Research plan for %s (status %s, cap %s rps/host)"
              % (program, status, plan["rate_limit_rps_per_host"]))
        for s in stages:
            print("  %-22s gate=%-28s coverage=%s%s"
                  % (s["stage"], s["gate"], s["coverage"],
                     "" if s["needed"] else "  [complete — skippable]"))
        print(plan["note"])
    return 0

def cmd_research_summary(a):
    coverage = _xeiran_rows(
        a, "SELECT category, status FROM coverage WHERE program=?",
        (a.program,))
    findings = _xeiran_rows(
        a, "SELECT state, COUNT(*) AS n FROM findings WHERE program=? "
           "GROUP BY state", (a.program,))
    permissions = _xeiran_rows(
        a, "SELECT technique, status FROM permissions WHERE program=?",
        (a.program,))
    if coverage is None:
        print("XEIRAN database unavailable at %s" % _xeiran_db_path(a))
        return 1
    touched = sum(1 for c in coverage if c["status"] != "untouched")
    summary = {"program": a.program,
               "coverage": {"touched": touched, "total": 17,
                            "categories": coverage},
               "findings_by_state": {r["state"]: r["n"]
                                     for r in findings or []},
               "permissions": {r["technique"]: r["status"]
                               for r in permissions or []}}
    if a.json:
        print(json.dumps(summary, indent=2))
    else:
        print("Research summary for %s" % a.program)
        print("  coverage: %d/17 categories touched" % touched)
        for c in coverage:
            print("    %-28s %s" % (c["category"], c["status"]))
        print("  findings by state: %s"
              % (summary["findings_by_state"] or "none"))
        print("  permissions: %s" % (summary["permissions"] or "none set"))
    return 0

def cmd_findings(a):
    from core.db import ResearchDB
    db = ResearchDB(a.db or os.path.join(REPO, "data", "research.db"))
    rows = [{k: r[k] for k in ("id", "program", "asset", "title", "state")}
            for r in db.findings()]
    db.close()
    print(json.dumps(rows, indent=2))
    return 0

def cmd_finding_validate(a):
    return subprocess.call([sys.executable, os.path.join(REPO, "lib", "validate.py"),
                            "check", a.file])

def cmd_report(a):
    return run_script("scripts/reporting/report_generator.py", [a.file])

def cmd_tests(a):
    return subprocess.call(["bash", os.path.join(REPO, "scripts", "run_tests.sh")])

def main():
    ap = argparse.ArgumentParser(prog="bbx", description=__doc__)
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("doctor")
    p = sub.add_parser("programs"); p.add_argument("action", choices=["list"])
    p.add_argument("--programs-dir", default=PROGRAMS_DIR)
    p = sub.add_parser("scope"); p.add_argument("action", choices=["check"])
    p.add_argument("config"); p.add_argument("hosts", nargs="+")
    p = sub.add_parser("tools"); p.add_argument("action", choices=["check"])
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("recon"); p.add_argument("action", choices=["plan"])
    p.add_argument("config"); p.add_argument("scope_file")
    p = sub.add_parser("research"); p.add_argument("action", choices=["status", "summary"])
    p.add_argument("program"); p.add_argument("--db")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("plan"); p.add_argument("action", choices=["program"])
    p.add_argument("config"); p.add_argument("--db")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("findings"); p.add_argument("action", choices=["list"])
    p.add_argument("--db")
    p = sub.add_parser("finding"); p.add_argument("action", choices=["validate"])
    p.add_argument("file")
    p = sub.add_parser("report"); p.add_argument("action", choices=["generate"])
    p.add_argument("file")
    sub.add_parser("tests").add_argument("action", choices=["run"])
    a = ap.parse_args()
    handlers = {("doctor", None): cmd_doctor, ("programs", "list"): cmd_programs,
                ("scope", "check"): cmd_scope, ("tools", "check"): cmd_tools,
                ("recon", "plan"): cmd_recon_plan,
                ("research", "status"): cmd_research_status,
                ("research", "summary"): cmd_research_summary,
                ("plan", "program"): cmd_plan_program,
                ("findings", "list"): cmd_findings,
                ("finding", "validate"): cmd_finding_validate,
                ("report", "generate"): cmd_report, ("tests", "run"): cmd_tests}
    key = (a.cmd, getattr(a, "action", None))
    if key not in handlers:
        ap.print_help(); return 1
    return handlers[key](a)

if __name__ == "__main__":
    sys.exit(main())
