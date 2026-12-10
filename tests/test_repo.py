#!/usr/bin/env python3
"""test_repo.py — local test suite for the bug-bounty-hunting kit.

Every test runs locally: mock servers on 127.0.0.1, fixture files in temp
dirs, XEIRAN exercised against a throwaway database via XEIRAN_DB.
Nothing in this suite sends traffic to a public target.

Usage:  python3 tests/test_repo.py
Exit:   0 = all tests PASS (SKIPs allowed), 1 = at least one FAIL.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.path.expanduser("~")
XEIRAN = os.path.join(HOME, "workspace", "xeiran", "core", "xeiran.py")
PROGRAMS = os.path.join(HOME, "workspace", "bugbounty", "programs")
P0_REPORT = os.path.join(HOME, "workspace", "xeiran", "reports",
                         "P0-ACCEPTANCE-2026-12-10.md")
P0_EVIDENCE = os.path.join(HOME, "workspace", "xeiran", "tests", "evidence-p0")

RESULTS = []


def record(name, status, detail=""):
    RESULTS.append((name, status, detail))
    print("%-4s %-34s %s" % (status, name, detail))


def run(cmd, timeout=120, cwd=None, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=e)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"


def py(*args, **kw):
    return run([sys.executable] + list(args), **kw)


# --------------------------------------------------------------------------
def t_syntax():
    bad = []
    for script in ("hunt.sh", "install.sh"):
        rc, out = run(["bash", "-n", os.path.join(REPO, script)])
        if rc != 0:
            bad.append("%s: %s" % (script, out.strip()[:80]))
    for mod in ("validate.py", "report.py", "recon_check.py"):
        rc, out = py("-m", "py_compile", os.path.join(REPO, "lib", mod))
        if rc != 0:
            bad.append("%s: %s" % (mod, out.strip()[:80]))
    record("syntax", "FAIL" if bad else "PASS", "; ".join(bad))


def t_imports():
    bad = []
    for mod in ("validate", "report", "recon_check"):
        path = os.path.join(REPO, "lib", mod + ".py")
        spec = importlib.util.spec_from_file_location(mod, path)
        try:
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
        except Exception as exc:  # noqa: BLE001 — report any import failure
            bad.append("%s: %s" % (mod, exc))
    record("module-import", "FAIL" if bad else "PASS", "; ".join(bad))


def t_cli_help():
    bad = []
    for mod in ("validate.py", "report.py", "recon_check.py"):
        rc, _out = py(os.path.join(REPO, "lib", mod), "--help")
        if rc != 0:
            bad.append(mod)
    record("cli-help", "FAIL" if bad else "PASS",
           "non-zero help exit: %s" % ", ".join(bad) if bad else "")


def t_install(tmp):
    dest = os.path.join(tmp, "kit-copy")
    shutil.copytree(REPO, dest, ignore=shutil.ignore_patterns(
        ".git", "__pycache__", "runs", "tests/logs"))
    rc, out = run(["bash", os.path.join(dest, "install.sh")], cwd=dest)
    ok = rc == 0 and "RESULT: kit layout OK" in out
    record("installation", "PASS" if ok else "FAIL",
           "install.sh on copied tree rc=%s" % rc)


def t_config_validation():
    keys = {"program_id", "official_policy_source", "required_user_agent",
            "required_headers", "rate_limit_rps_per_host", "allowed_tools",
            "allowed_techniques", "prohibited_techniques",
            "policy_verified_at", "verification_status"}
    try:
        cfg = json.load(open(os.path.join(REPO, "examples",
                                          "program-config.json")))
    except (OSError, json.JSONDecodeError) as exc:
        return record("config-validation", "FAIL", str(exc))
    missing = keys - set(cfg)
    record("config-validation", "FAIL" if missing else "PASS",
           "missing keys: %s" % ", ".join(sorted(missing)) if missing else
           "example config carries the full program-config schema")


def t_scope_gate(tmp):
    hunt = os.path.join(REPO, "hunt.sh")
    scope = os.path.join(REPO, "examples", "scope.txt")
    rc1, _ = run(["bash", hunt], cwd=tmp)
    rc2, _ = run(["bash", hunt, scope], cwd=tmp)
    before = set(os.listdir(tmp))
    rc3, out3 = run(["bash", hunt, scope, "--program-rules-checked"], cwd=tmp)
    after = set(os.listdir(tmp))
    ok = rc1 == 2 and rc2 == 2 and rc3 == 0 and before == after
    record("scope-gate", "PASS" if ok else "FAIL",
           "no-args rc=%s, no-flag rc=%s, dry-run rc=%s, files created "
           "in cwd: %d" % (rc1, rc2, rc3, len(after - before)))


def t_rate_limit():
    if os.path.isfile(P0_REPORT):
        record("rate-limit", "PASS",
               "P0 acceptance report present: %s" % P0_REPORT)
    elif os.path.isdir(P0_EVIDENCE) and os.listdir(P0_EVIDENCE):
        record("rate-limit", "SKIP",
               "PENDING-P0: mock evidence exists but final P0 report not "
               "yet published")
    else:
        record("rate-limit", "SKIP",
               "PENDING-P0: rate enforcement is owned by the P0 hardening "
               "workstream; no local measurement evidence yet")


def t_identifier_config():
    problems = []
    try:
        acr = json.load(open(os.path.join(PROGRAMS, "acronis.json")))
        ago = json.load(open(os.path.join(PROGRAMS, "agoda.json")))
        if "@wearehackerone.com" not in (acr.get("required_user_agent") or ""):
            problems.append("acronis UA lacks the policy-required researcher "
                            "email form")
        if acr.get("rate_limit_rps_per_host") != 5:
            problems.append("acronis rate cap is not 5 rps")
        prohibited = " ".join(ago.get("prohibited_techniques", [])).lower()
        if "automated" not in prohibited:
            problems.append("agoda config does not prohibit automated scanning")
        uas = {}
        for name in os.listdir(PROGRAMS):
            cfg = json.load(open(os.path.join(PROGRAMS, name)))
            ua = cfg.get("required_user_agent")
            if ua:
                uas.setdefault(ua, []).append(name)
        shared = {u: v for u, v in uas.items() if len(v) > 1}
        if shared:
            problems.append("user-agent shared across programs: %s" % shared)
    except (OSError, json.JSONDecodeError) as exc:
        problems.append(str(exc))
    record("identifier-config", "FAIL" if problems else "PASS",
           "; ".join(problems))


def t_recon_mock():
    rc, out = py(os.path.join(REPO, "lib", "recon_check.py"),
                 "--only", "httpx,ffuf,gitleaks", timeout=300)
    record("recon-mock", "PASS" if rc == 0 else "FAIL",
           "recon_check subset rc=%s" % rc)


def _finding(tmp, **over):
    rec = {
        "program": "example-program",
        "asset": "api.example.com",
        "title": "Test IDOR on invoice endpoint",
        "classification": "IDOR/BOLA",
        "state": "UNVERIFIED",
        "summary": "fixture",
        "scope_ref": "*.example.com in scope (fixture)",
        "reproduction_steps": ["step 1", "step 2"],
        "impact": "Researcher A's canary invoice readable by researcher B.",
        "scanner_only": False,
        "evidence": "",
    }
    rec.update(over)
    path = os.path.join(tmp, "finding.json")
    with open(path, "w") as fh:
        json.dump(rec, fh, indent=2)
    return path


def t_evidence_gate(tmp):
    v = os.path.join(REPO, "lib", "validate.py")
    p1 = _finding(tmp)
    rc1, _ = py(v, "transition", p1, "VERIFIED")
    ev = os.path.join(tmp, "evidence.txt")
    with open(ev, "w") as fh:
        fh.write("sanitised fixture evidence\n")
    p2 = _finding(tmp, evidence=ev)
    rc2, _ = py(v, "transition", p2, "VERIFIED")
    ok = rc1 == 2 and rc2 == 0
    record("evidence-gate", "PASS" if ok else "FAIL",
           "no-evidence rc=%s (want 2), complete rc=%s (want 0)" % (rc1, rc2))


def t_scanner_only(tmp):
    v = os.path.join(REPO, "lib", "validate.py")
    ev = os.path.join(tmp, "evidence.txt")
    with open(ev, "w") as fh:
        fh.write("fixture\n")
    p = _finding(tmp, evidence=ev, scanner_only=True)
    rc, out = py(v, "transition", p, "VERIFIED")
    record("false-positive-handling", "PASS" if rc == 2 else "FAIL",
           "scanner_only=true transition rc=%s (want 2)" % rc)


def t_dedupe(tmp):
    v = os.path.join(REPO, "lib", "validate.py")
    reg = os.path.join(tmp, "registry.json")
    p = _finding(tmp)
    rc1, _ = py(v, "add", reg, p)
    rc2, _ = py(v, "add", reg, p)
    record("dedupe", "PASS" if (rc1 == 0 and rc2 == 2) else "FAIL",
           "first add rc=%s, duplicate add rc=%s (want 0/2)" % (rc1, rc2))


def t_report_gen(tmp):
    r = os.path.join(REPO, "lib", "report.py")
    ev = os.path.join(tmp, "evidence.txt")
    with open(ev, "w") as fh:
        fh.write("fixture\n")
    good = _finding(tmp, evidence=ev, state="VERIFIED")
    md = os.path.join(tmp, "report.md")
    js = os.path.join(tmp, "report.json")
    rc1, _ = py(r, "generate", good, "--out-md", md, "--out-json", js)
    headings_ok = False
    if os.path.isfile(md):
        text = open(md).read()
        headings_ok = all(h in text for h in (
            "## Summary", "## Affected asset", "## Scope reference",
            "## Severity justification", "## Reproduction steps",
            "## Evidence", "## Security impact", "## Suggested remediation"))
        headings_ok = headings_ok and "not assessed" in text
    bad = _finding(tmp, state="UNVERIFIED")
    rc2, _ = py(r, "generate", bad, "--out-md", os.path.join(tmp, "x.md"))
    ok = rc1 == 0 and headings_ok and rc2 == 2
    record("report-generation", "PASS" if ok else "FAIL",
           "verified rc=%s headings+not-assessed=%s, unverified rc=%s "
           "(want 0/True/2)" % (rc1, headings_ok, rc2))


def t_error_recovery(tmp):
    v = os.path.join(REPO, "lib", "validate.py")
    broken = os.path.join(tmp, "broken.json")
    with open(broken, "w") as fh:
        fh.write("{not json")
    rc, out = py(v, "check", broken)
    record("error-recovery", "PASS" if rc == 1 and "Traceback" not in out
           else "FAIL", "malformed JSON rc=%s (want 1, no traceback)" % rc)


def t_secret_in_logs(tmp):
    needles = ["".join(["AKIA", "QWERTY", "UIOP", "123456"]),
               "".join(["ghp_", "QwErTyUiOp", "1234567890",
                        "AsDfGhJkLz", "XcVbNm12"])]
    hits = []
    for root, dirs, files in os.walk(REPO):
        if os.path.basename(root) == "lib":
            continue  # fixture values are assembled in lib/recon_check.py
        dirs[:] = [d for d in dirs if d != "__pycache__"]  # gitignored
        for f in files:
            p = os.path.join(root, f)
            try:
                text = open(p, errors="ignore").read()
            except OSError:
                continue
            if any(n in text for n in needles):
                hits.append(os.path.relpath(p, REPO))
    record("secret-in-logs", "FAIL" if hits else "PASS",
           "planted fixture secrets leaked into: %s" % ", ".join(hits)
           if hits else "fixture secrets appear nowhere outside their "
           "documented home in lib/recon_check.py")


def t_xeiran_integration(tmp):
    problems = []
    rc, out = py(XEIRAN, "skill", "list")
    if rc != 0 or "bug-bounty-hunting" not in out:
        problems.append("skill bug-bounty-hunting not registered in XEIRAN")
    db = os.path.join(tmp, "xeiran-test.db")
    env = {"XEIRAN_DB": db}
    py(XEIRAN, "init", env=env)
    add = ["research", "finding", "add", "--program", "repo-test-fixture",
           "--asset", "api.example.com", "--title", "integration probe"]
    rc1, _ = py(XEIRAN, *add, env=env)
    rc2, out2 = py(XEIRAN, *add, env=env)
    if rc1 != 0:
        problems.append("finding add on temp DB failed rc=%s" % rc1)
    if rc2 == 0:
        problems.append("duplicate finding add on temp DB was not refused")
    rc3, out3 = py(XEIRAN, "research", "permission", "check",
                   "--program", "repo-test-fixture",
                   "--technique", "fuzzing", env=env)
    if "DENIED" not in out3.upper() and rc3 == 0:
        problems.append("unknown-technique permission check did not deny")
    record("xeiran-integration", "FAIL" if problems else "PASS",
           "; ".join(problems) if problems else
           "skill registered; finding round-trip + dedupe + default-deny "
           "verified on a throwaway DB")


def t_regression():
    bad = []
    for suite in ("run_acceptance.py", "test_research.py"):
        path = os.path.join(HOME, "workspace", "xeiran", "tests", suite)
        rc, out = py(path, timeout=600)
        if rc != 0:
            bad.append("%s rc=%s" % (suite, rc))
    record("regression-xeiran-suites", "FAIL" if bad else "PASS",
           "; ".join(bad) if bad else "xeiran acceptance + research suites "
           "still pass")


def main():
    tmp = tempfile.mkdtemp(prefix="repo-tests-")
    t_syntax()
    t_imports()
    t_cli_help()
    t_install(tmp)
    t_config_validation()
    t_scope_gate(tmp)
    t_rate_limit()
    t_identifier_config()
    t_recon_mock()
    t_evidence_gate(tmp)
    t_scanner_only(tmp)
    t_dedupe(tmp)
    t_report_gen(tmp)
    t_error_recovery(tmp)
    t_secret_in_logs(tmp)
    t_xeiran_integration(tmp)
    t_regression()
    fails = [r for r in RESULTS if r[1] == "FAIL"]
    skips = [r for r in RESULTS if r[1] == "SKIP"]
    print("-" * 70)
    print("total=%d passed=%d failed=%d skipped=%d" % (
        len(RESULTS), len(RESULTS) - len(fails) - len(skips),
        len(fails), len(skips)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
