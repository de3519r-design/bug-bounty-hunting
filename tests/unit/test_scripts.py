import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
RESULTS = []
def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print("%-4s %-40s %s" % ("PASS" if ok else "FAIL", name, detail))
def finish(suite):
    bad = [n for n, ok in RESULTS if not ok]
    print("%s: %d/%d PASS" % (suite, len(RESULTS) - len(bad), len(RESULTS)))
    return 1 if bad else 0

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS = os.path.join(ROOT, "scripts")

# finding_validator.py is a deliberate thin wrapper: it forwards argv to
# lib/validate.py and propagates that engine's exit code (1 for usage
# errors, by the engine's own convention). It is tested against the
# engine's contract, not argparse's.
DELEGATING = {"scripts/validation/finding_validator.py"}


def _run(args, timeout=20):
    return subprocess.run(args, capture_output=True, text=True,
                          timeout=timeout, cwd=ROOT)


def main():
    py_scripts, sh_scripts = [], []
    for base, _dirs, files in os.walk(SCRIPTS):
        for f in sorted(files):
            path = os.path.join(base, f)
            rel = os.path.relpath(path, ROOT)
            if f.endswith(".py"):
                py_scripts.append((rel, path))
            elif f.endswith(".sh"):
                sh_scripts.append((rel, path))
    record("script inventory found",
           len(py_scripts) == 40 and len(sh_scripts) == 13,
           "py=%d sh=%d" % (len(py_scripts), len(sh_scripts)))

    compile_fail, help_fail, err_fail = [], [], []
    for rel, path in py_scripts:
        try:
            subprocess.run([sys.executable, "-m", "py_compile", path],
                           capture_output=True, timeout=20, check=True)
        except Exception:
            compile_fail.append(rel)
            continue
        try:
            h = _run([sys.executable, path, "--help"])
            if h.returncode != 0 or "usage" not in (h.stdout + h.stderr).lower():
                help_fail.append(rel)
        except Exception:
            help_fail.append(rel)
            continue
        try:
            e = _run([sys.executable, path, "--no-such-flag-xyz"])
            if rel in DELEGATING:
                if e.returncode == 0 or "validate.py" not in (e.stdout + e.stderr):
                    err_fail.append(rel)
            elif e.returncode != 2:
                err_fail.append(rel)
        except Exception:
            err_fail.append(rel)
    record("all python scripts compile", not compile_fail, str(compile_fail))
    record("all python scripts answer --help", not help_fail, str(help_fail))
    record("unknown flags rejected with usage exit",
           not err_fail, str(err_fail))

    sh_fail = []
    for rel, path in sh_scripts:
        r = _run(["bash", "-n", path])
        if r.returncode != 0:
            sh_fail.append(rel)
    record("all shell scripts parse (bash -n)", not sh_fail, str(sh_fail))
    return finish("unit/scripts")

if __name__ == "__main__":
    sys.exit(main())
