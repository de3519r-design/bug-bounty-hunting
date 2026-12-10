#!/usr/bin/env python3
"""bbx — XEIRAN-facing CLI adapter for the bug-bounty-hunting framework.

Maps the directive's command surface onto REAL capabilities:

    bbx doctor                      environment + tool health        (full)
    bbx programs list               program configs + validity       (full)
    bbx scope check CFG hosts...    scope/exclusion matching         (full)
    bbx tools check                 adapter health for 15 tools      (full)
    bbx recon plan CFG SCOPE        gated stage plan, nothing runs   (full)
    bbx research status PROGRAM     XEIRAN coverage for a program    (adapter-thin: XEIRAN CLI)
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
    p = sub.add_parser("research"); p.add_argument("action", choices=["status"])
    p.add_argument("program"); p.add_argument("--db")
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
                ("findings", "list"): cmd_findings,
                ("finding", "validate"): cmd_finding_validate,
                ("report", "generate"): cmd_report, ("tests", "run"): cmd_tests}
    key = (a.cmd, getattr(a, "action", None))
    if key not in handlers:
        ap.print_help(); return 1
    return handlers[key](a)

if __name__ == "__main__":
    sys.exit(main())
