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

import importlib.util, threading
from modules.reconnaissance import probe_http

def load_mock():
    path = os.path.join(os.path.dirname(__file__), "..", "mocks", "mock_server.py")
    spec = importlib.util.spec_from_file_location("mock_server", path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def main():
    mock = load_mock()
    srv = mock.serve(0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try:
        r = probe_http("http://127.0.0.1:%d/health" % port)
        record("mock probe 200", r["status"] == 200, str(r["status"]))
        record("mock probe headers captured", r["headers"].get("X-Fixture") == "bbh-mock")
        r2 = probe_http("http://127.0.0.1:%d/nope" % port)
        record("mock probe 404 handled", r2["status"] == 404)
        record("mock saw requests", len(mock.REQUESTS) == 2)
    finally:
        srv.shutdown()
    return finish("integration/recon-mock")

if __name__ == "__main__":
    sys.exit(main())
