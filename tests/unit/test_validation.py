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
from modules.validation import classify_fp, confidence, evidence_consistency
from modules.reporting import build_report, render_markdown, inventory_csv

def load_lib(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib", name + ".py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def main():
    validate = load_lib("validate")
    record("fp scanner-only needs review", classify_fp({"scanner_only": True}) == "NEEDS_MANUAL_REVIEW")
    record("fp out of scope", classify_fp({}, in_scope=False) == "OUT_OF_SCOPE")
    record("fp reproduced true positive", classify_fp({}, reproduced=True) == "TRUE_POSITIVE")
    record("confidence cap for scanner-only", confidence({"scanner_only": True, "evidence": "e", "reproduction_steps": ["x"], "impact": "i"}) <= 40)
    record("confidence rewards reproduction", confidence({"evidence": "e", "reproduction_steps": ["x"], "impact": "i"}, reproduced=True) >= 80)
    with tempfile.TemporaryDirectory() as td:
        ev = os.path.join(td, "ev.txt"); open(ev, "w").write("proof")
        rec = {"program": "p", "asset": "a.example.com", "title": "t",
               "classification": "IDOR", "state": "VERIFIED", "evidence": ev,
               "reproduction_steps": ["step"], "impact": "impact", "scope_ref": "scope",
               "scanner_only": False}
        record("evidence consistency clean", evidence_consistency(rec) == [])
        bad = dict(rec); bad["evidence"] = os.path.join(td, "missing.txt")
        record("evidence consistency flags missing file", len(evidence_consistency(bad)) == 1)
        rep = build_report(rec)
        record("report build", rep["title"] == "t" and rep["cvss"] == "not assessed")
        record("report markdown sections", "## Security impact" in render_markdown(rep))
        record("inventory csv", "a.example.com" in inventory_csv([rec]))
        reg = os.path.join(td, "reg.json")
        f1 = os.path.join(td, "f1.json"); json.dump(rec, open(f1, "w"))
        rc1 = validate.main(["validate.py", "add", reg, f1])
        rc2 = validate.main(["validate.py", "add", reg, f1])
        record("registry add once", rc1 == 0)
        record("registry duplicate refused", rc2 == 2)
    return finish("unit/validation")

if __name__ == "__main__":
    sys.exit(main())
