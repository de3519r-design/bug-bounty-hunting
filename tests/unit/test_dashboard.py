import json, os, sqlite3, subprocess, sys, tempfile, time
import urllib.request, urllib.error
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
TOKEN = "test-token-1234567890"
PORT = 8899
BASE = "http://127.0.0.1:%d" % PORT
MARKER = "SECRETMARKER- DO-NOT-RENDER"

SCHEMA = """
CREATE TABLE tasks (id INTEGER, objective TEXT, objective_hash TEXT,
  division TEXT, state TEXT, created_at TEXT, updated_at TEXT,
  checkpoint TEXT);
CREATE TABLE findings (id INTEGER, program TEXT, asset TEXT, title TEXT,
  title_hash TEXT, state TEXT, severity_claimed TEXT, evidence_path TEXT,
  notes TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE coverage (program TEXT, category TEXT, status TEXT,
  updated_at TEXT);
CREATE TABLE permissions (program TEXT, technique TEXT, status TEXT,
  source TEXT, checked_at TEXT);
CREATE TABLE incidents (incident_id INTEGER, task_id INTEGER,
  agent_id TEXT, category TEXT, signature TEXT, fingerprint TEXT,
  environment TEXT, root_cause TEXT, failed_approach TEXT,
  corrective_action TEXT, verified_solution TEXT, prevention_rule TEXT,
  recurrence_count INTEGER, verification_status TEXT, created_at TEXT,
  updated_at TEXT);
"""


def req(path, headers=None, data=None, method=None):
    r = urllib.request.Request(BASE + path, headers=headers or {},
                               data=data, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode(), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


def main():
    tmp = tempfile.mkdtemp(prefix="bbh-dash-")
    db_path = os.path.join(tmp, "xeiran.db")
    db = sqlite3.connect(db_path)
    db.executescript(SCHEMA)
    db.execute("INSERT INTO tasks VALUES (1,'obj one','h','research',"
               "'COMPLETED','2026-01-01','2026-01-02',?)", (MARKER,))
    db.execute("INSERT INTO tasks VALUES (2,'obj two','h','research',"
               "'PLANNED','2026-01-01','2026-01-02','')")
    db.execute("INSERT INTO findings VALUES (1,'acme','a.example',"
               "'Test finding title','th','VERIFIED','High','/secret/path',"
               "?,'2026-01-01','2026-01-02')", (MARKER,))
    db.execute("INSERT INTO findings VALUES (2,'acme','a.example',"
               "'Queued finding','th2','UNVERIFIED',NULL,'',"
               "'','2026-01-01','2026-01-02')")
    db.execute("INSERT INTO coverage VALUES ('acme','recon','done',"
               "'2026-01-02')")
    db.execute("INSERT INTO permissions VALUES ('acme','passive research',"
               "'ALLOWED','policy','2026-01-02')")
    db.execute("INSERT INTO incidents VALUES (1,1,'x','cat','sig','fp','env',"
               "'rc','fa','ca','vs','pr',2,'verified','2026-01-01',"
               "'2026-01-02')")
    db.commit(); db.close()
    health_path = os.path.join(tmp, "health.json")
    with open(health_path, "w") as f:
        json.dump({"results": [{"tool": "httpx", "status": "PASS",
                                "detail": "v1"}],
                   "summary": {"PASS": 1}}, f)

    env = dict(os.environ, BBH_DASH_TOKEN=TOKEN, BBH_DASH_PORT=str(PORT),
               BBH_XEIRAN_DB=db_path, BBH_HEALTH_JSON=health_path)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "dashboard", "server.py")],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True)
    try:
        for _ in range(50):
            try:
                code, _, _ = req("/api/summary")
                break
            except Exception:
                time.sleep(0.2)
        code, body, _ = req("/api/summary")
        record("unauthenticated API refused", code == 401, str(code))
        code, body, _ = req("/")
        record("unauthenticated page refused", code == 401, str(code))

        hdr = {"X-Dash-Token": TOKEN}
        code, body, _ = req("/api/summary", headers=hdr)
        data = json.loads(body) if code == 200 else {}
        record("summary counts real rows",
               code == 200 and data.get("tasks_total") == 2
               and data.get("findings_by_state", {}).get("VERIFIED") == 1
               and data.get("validation_queue") == 1, str(data)[:160])
        code, body, _ = req("/api/tools", headers=hdr)
        record("tools endpoint serves health data",
               code == 200 and "httpx" in body)
        code, body, _ = req("/", headers=hdr)
        record("page renders finding title",
               code == 200 and "Test finding title" in body)
        record("non-whitelisted data never rendered",
               MARKER not in body and "/secret/path" not in body)
        code, body, _ = req("/api/findings", headers=hdr)
        record("API responses are whitelisted too",
               MARKER not in body and "notes" not in body)

        code, _, headers = req("/login", data=b"token=wrong-token-value",
                               method="POST")
        record("wrong login token refused", code == 403, str(code))
        # no-redirect opener: capture the 303 + Set-Cookie as issued,
        # instead of urllib following it into an unauthenticated GET /
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(_NoRedirect)
        login_req = urllib.request.Request(
            BASE + "/login", data=("token=" + TOKEN).encode(), method="POST")
        try:
            with opener.open(login_req, timeout=5) as resp:
                code, headers = resp.status, resp.headers
        except urllib.error.HTTPError as e:
            code, headers = e.code, e.headers
        cookie = headers.get("Set-Cookie", "")
        record("login issues HMAC cookie, not the token",
               code in (200, 303) and TOKEN not in cookie
               and "HttpOnly" in cookie, str(code))
        code, body, _ = req("/", headers={"Cookie": cookie.split(";")[0]})
        record("cookie session works", code == 200, str(code))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    weak = subprocess.run(
        [sys.executable, os.path.join(ROOT, "dashboard", "server.py")],
        env=dict(os.environ, BBH_DASH_TOKEN="short",
                 BBH_DASH_PORT="8898"),
        capture_output=True, text=True, timeout=10)
    record("weak token refused at startup",
           weak.returncode == 2 and "refusing to start" in weak.stderr)
    return finish("unit/dashboard")

if __name__ == "__main__":
    sys.exit(main())
