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

import tempfile
from modules.evidence import EvidenceStore, redact_text, contains_secret

def main():
    record("redacts bearer", "REDACTED" in redact_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz"))
    record("redacts cookie", "REDACTED" in redact_text("Cookie: session=abc"))
    record("redacts aws key", "REDACTED" in redact_text("key " + "AKIA" + "IOSFODNN7EXAMPLE" + " here"))
    record("contains_secret detects", contains_secret("password = hunter2"))
    record("clean text untouched", not contains_secret("a perfectly ordinary note"))
    with tempfile.TemporaryDirectory() as td:
        store = EvidenceStore(td)
        e = store.add_text("p|a|t", "note", "token: abcdefghijklmnopqrstuvwxyz0123456789")
        record("store redacts on write", open(os.path.join(td, e["file"])).read().find("abcdefghijklmnopqrstuvwxyz") == -1)
        record("integrity verify ok", store.verify(e))
        with open(os.path.join(td, e["file"]), "a") as fh: fh.write("tamper")
        record("tamper detected", not store.verify(e))
        record("for_finding mapping", len(store.for_finding("p|a|t")) == 1)
    return finish("unit/evidence")

if __name__ == "__main__":
    sys.exit(main())
