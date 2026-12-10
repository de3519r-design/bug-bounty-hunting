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

import importlib.util, json, tempfile
from core import permissions
from core.exceptions import PolicyDenied
from core.orchestrator import Orchestrator

BASE = {"program_id": "example", "verification_status": "verified",
        "allowed_tools": ["httpx"], "allowed_techniques": ["HTTP requests"],
        "prohibited_techniques": ["fuzzing"], "scope_roots": ["example.com"],
        "rate_limit_rps_per_host": 5, "required_user_agent": "UA test",
        "required_headers": {}}

def expect_denied(name, cfg, tool="httpx", technique="HTTP requests", **kw):
    try:
        permissions.check(cfg, tool, technique, **kw)
        record(name, False, "gate PASSED unexpectedly")
    except PolicyDenied:
        record(name, True)

def main():
    gate = permissions.check(BASE, "httpx", "HTTP requests")
    record("gate passes valid config", gate.rate_cap == 5)
    c = dict(BASE); c["verification_status"] = "unverified"
    expect_denied("unverified program refused", c)
    c = dict(BASE); c["rate_limit_rps_per_host"] = None
    expect_denied("null rate cap refused (fail closed)", c)
    c = dict(BASE); c["required_user_agent"] = ""
    expect_denied("empty UA refused (fail closed)", c)
    expect_denied("tool not allowed refused", BASE, tool="nuclei")
    expect_denied("prohibited technique refused", BASE, technique="fuzzing")
    expect_denied("unknown technique refused", BASE, technique="port scanning")
    expect_denied("registry required but absent refused", BASE, require_registry=True)
    from tools.adapters.httpx import HttpxAdapter
    from tools.adapters.gitleaks import GitleaksAdapter
    try:
        HttpxAdapter().run(targets_file="/dev/null")
        record("active adapter refuses without GatePass", False)
    except PolicyDenied:
        record("active adapter refuses without GatePass", True)
    try:
        HttpxAdapter().run(gatepass=type("G", (), {"tool": "nuclei"})(), targets_file="/dev/null")
        record("adapter refuses GatePass for another tool", False)
    except PolicyDenied:
        record("adapter refuses GatePass for another tool", True)
    from tools.adapters.katana import KatanaAdapter
    from core.exceptions import ToolUnavailable
    try:
        KatanaAdapter().run(gatepass=type("G", (), {"tool": "katana"})(), url="http://127.0.0.1/")
        record("katana adapter reports UNAVAILABLE", False)
    except ToolUnavailable:
        record("katana adapter reports UNAVAILABLE", True)
    validate_spec = importlib.util.spec_from_file_location("v", os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib", "validate.py"))
    validate = importlib.util.module_from_spec(validate_spec); validate_spec.loader.exec_module(validate)
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, "f.json")
        rec = {"program": "p", "asset": "a", "title": "t", "classification": "X",
               "state": "UNVERIFIED", "scanner_only": True}
        json.dump(rec, open(f, "w"))
        rc = validate.main(["validate.py", "transition", f, "VERIFIED"])
        record("VERIFIED refused for scanner-only w/o evidence", rc == 2)
    return finish("security/gates")

if __name__ == "__main__":
    sys.exit(main())
