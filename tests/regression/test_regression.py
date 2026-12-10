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

import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def main():
    # The pre-expansion suite (17 tests) must keep passing unchanged.
    p = subprocess.run([sys.executable, os.path.join(REPO, "tests", "test_repo.py")],
                       capture_output=True, text=True, timeout=600)
    out = (p.stdout or "") + (p.stderr or "")
    record("legacy suite exit 0", p.returncode == 0, out.strip().splitlines()[-1] if out.strip() else "")
    record("legacy suite reports 17 tests", "17" in out)
    for script in ("hunt.sh", "install.sh"):
        p = subprocess.run(["bash", "-n", os.path.join(REPO, script)],
                           capture_output=True, text=True)
        record("bash -n %s" % script, p.returncode == 0)
    return finish("regression")

if __name__ == "__main__":
    sys.exit(main())
