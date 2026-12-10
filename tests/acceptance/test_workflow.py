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

import importlib.util, json, tempfile, threading
from core.db import ResearchDB
from modules.evidence import EvidenceStore
from modules.reporting import build_report, render_markdown

def load_mock():
    path = os.path.join(os.path.dirname(__file__), "..", "mocks", "mock_server.py")
    spec = importlib.util.spec_from_file_location("mock_server", path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def main():
    from modules.reconnaissance import probe_http
    mock = load_mock(); srv = mock.serve(0); port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as td:
            db = ResearchDB(os.path.join(td, "r.db")); db.migrate()
            db.add_program("fixture-program")
            r = probe_http("http://127.0.0.1:%d/api/users/1" % port)
            record("step1 recon against mock", r["status"] == 200)
            store = EvidenceStore(os.path.join(td, "evidence"))
            entry = store.add_http_exchange("fixture-program|127.0.0.1|Mock IDOR review",
                                            {"method": "GET", "url": "/api/users/1"},
                                            {"status": r["status"]})
            record("step2 evidence stored+verified", store.verify(entry))
            rec = {"program": "fixture-program", "asset": "127.0.0.1",
                   "title": "Mock IDOR review", "classification": "BOLA",
                   "state": "HYPOTHESIS", "scanner_only": False}
            fid, created = db.add_finding(rec)
            record("step3 finding registered", created)
            ev_path = os.path.join(td, "evidence", entry["file"])
            rec.update({"state": "VERIFIED", "evidence": ev_path,
                        "reproduction_steps": ["GET /api/users/1 with test account B"],
                        "impact": "fixture-only demonstration", "scope_ref": "localhost fixture"})
            db.set_finding_state(fid, "VERIFIED", "manual reproduction on mock")
            rep = build_report(rec)
            md = render_markdown(rep)
            record("step4 report generated for VERIFIED", "Mock IDOR review" in md)
            db.close()
    finally:
        srv.shutdown()
    return finish("acceptance/workflow")

if __name__ == "__main__":
    sys.exit(main())
