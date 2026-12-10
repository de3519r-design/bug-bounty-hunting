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
from core.db import ResearchDB

def main():
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "r.db")
        db = ResearchDB(path)
        v = db.migrate()
        record("migration applies v1", v == 1, str(v))
        db.add_program("prog"); db.add_asset("prog", "a.example.com", True)
        record("asset stored", len(db.assets("prog")) == 1)
        rec = {"program": "prog", "asset": "a.example.com", "title": "IDOR on orders",
               "classification": "BOLA", "state": "HYPOTHESIS"}
        fid, created = db.add_finding(rec)
        record("finding inserted", created)
        fid2, created2 = db.add_finding(rec)
        record("finding dedupe", not created2 and fid2 == fid)
        db.set_finding_state(fid, "UNVERIFIED", "awaiting reproduction")
        rows = db.findings("prog")
        record("state transition recorded", rows[0]["state"] == "UNVERIFIED")
        hist = db.conn.execute("SELECT COUNT(*) c FROM validation_history").fetchone()["c"]
        record("validation history written", hist == 1)
        db.log_tool_run("httpx", ["httpx"], 0, "ok")
        db.close()
        import shutil
        bak = os.path.join(td, "bak.db"); shutil.copy2(path, bak)
        db2 = ResearchDB(bak)
        record("backup copy reopens with data", len(db2.findings("prog")) == 1)
        db2.close()
    return finish("integration/db")

if __name__ == "__main__":
    sys.exit(main())
