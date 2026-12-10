import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
RESULTS = []
def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print("%-4s %-40s %s" % ("PASS" if ok else "FAIL", name, detail))
def finish(suite):
    bad = [n for n, ok in RESULTS if not ok]
    print("%s: %d/%d PASS" % (suite, len(RESULTS) - len(bad), len(RESULTS)))
    return 1 if bad else 0

from core.config import load_config, load_tools, validate_program_config, ConfigError
from core.scope import host_in_scope, filter_scope
from core.registry import discover, catalogue
from core.orchestrator import Orchestrator, run_checked
from core.exceptions import TaskError
import json, tempfile

def main():
    cfg = load_config("default")
    record("config.default loads", cfg["concurrency"] >= 1)
    tools = load_tools()
    record("config.tools has 15 tools", len(tools) == 15, str(len(tools)))
    record("program template valid", validate_program_config(json.load(open("examples/program-config.json"))) == [])
    bad = validate_program_config({"program_id": "x"})
    record("program config missing keys flagged", len(bad) >= 3)
    pcfg = {"scope_roots": ["example.com"], "scope_patterns": ["*.example.com"]}
    record("scope root match", host_in_scope("api.example.com", pcfg))
    record("scope rejects other", not host_in_scope("evil.com", pcfg))
    record("scope exclusion wins", not host_in_scope("corp.example.com", pcfg, {"corp.example.com"}))
    record("internal-looking refused by wildcard", not host_in_scope("git.corp.example.com", pcfg, set()))
    pcfg2 = {"scope_roots": ["git.corp.example.com"], "scope_patterns": []}
    record("internal-looking allowed only when named exactly", host_in_scope("git.corp.example.com", pcfg2, set()))
    names = discover()
    record("registry discovers modules", len(names) >= 9, ",".join(names))
    cat = catalogue()
    record("registry catalogue all ok", all(c["status"] == "ok" for c in cat),
           "; ".join(c.get("error", "") for c in cat if c["status"] != "ok"))
    with tempfile.TemporaryDirectory() as td:
        ck = os.path.join(td, "tasks.json")
        orch = Orchestrator(max_workers=2, checkpoint_file=ck)
        orch.submit([sys.executable, "-c", "print('hi')"], name="ok-task")
        orch.submit([sys.executable, "-c", "import sys; sys.exit(3)"], name="bad-task")
        s = orch.run_all()
        by = {t["name"]: t["status"] for t in s["tasks"]}
        record("orchestrator success from exit 0", by.get("ok-task") == "SUCCEEDED")
        record("orchestrator failure from exit 3", by.get("bad-task") == "FAILED")
        record("orchestrator checkpoint written", os.path.exists(ck))
        orch2 = Orchestrator(checkpoint_file=ck)
        record("orchestrator checkpoint restores", len(orch2.tasks) == 2)
    try:
        run_checked([sys.executable, "-c", "import sys; sys.exit(7)"])
        record("run_checked raises on nonzero", False)
    except TaskError as e:
        record("run_checked raises on nonzero", e.exit_code == 7)
    return finish("unit/core")

if __name__ == "__main__":
    sys.exit(main())
