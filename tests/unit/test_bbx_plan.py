import json, os, sqlite3, subprocess, sys, tempfile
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
BBX = os.path.join(ROOT, "integrations", "xeiran", "bbx.py")


def run_bbx(args, db):
    env = dict(os.environ, XEIRAN_DB=db)
    p = subprocess.run([sys.executable, BBX] + args, capture_output=True,
                       text=True, timeout=60, env=env)
    return p.returncode, p.stdout + p.stderr


def main():
    tmp = tempfile.mkdtemp(prefix="bbh-bbx-")
    db_path = os.path.join(tmp, "xeiran.db")
    db = sqlite3.connect(db_path)
    db.executescript("""
    CREATE TABLE coverage (program TEXT, category TEXT, status TEXT,
      updated_at TEXT);
    CREATE TABLE permissions (program TEXT, technique TEXT, status TEXT,
      source TEXT, checked_at TEXT);
    CREATE TABLE findings (id INTEGER, program TEXT, asset TEXT,
      title TEXT, title_hash TEXT, state TEXT, severity_claimed TEXT,
      evidence_path TEXT, notes TEXT, created_at TEXT, updated_at TEXT);
    """)
    db.execute("INSERT INTO coverage VALUES ('acme','api surface','complete','t')")
    db.execute("INSERT INTO coverage VALUES ('acme','recon','in-progress','t')")
    db.execute("INSERT INTO permissions VALUES ('acme','passive research','ALLOWED','policy','t')")
    db.execute("INSERT INTO findings VALUES (1,'acme','a','t1','h','VERIFIED',NULL,'','','t','t')")
    db.execute("INSERT INTO findings VALUES (2,'acme','a','t2','h','LEAD',NULL,'','','t','t')")
    db.commit(); db.close()

    cfg = {"program_id": "acme", "verification_status": "verified",
           "rate_limit_rps_per_host": 5}
    cfg_path = os.path.join(tmp, "acme.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    rc, out = run_bbx(["plan", "program", cfg_path, "--json"], db_path)
    plan = json.loads(out) if rc == 0 else {}
    stages = plan.get("stages", [])
    record("plan issued for verified program",
           rc == 0 and plan.get("program") == "acme", "rc=%d" % rc)
    order = [s["stage"] for s in stages]
    deps_ok = all(all(order.index(d) < i for d in s["depends_on"])
                  for i, s in enumerate(stages))
    record("stage order respects dependencies", deps_ok, str(order))
    gates = {s["stage"]: s["gate"] for s in stages}
    record("known technique gate read from XEIRAN",
           gates.get("passive-recon") == "ALLOWED", str(gates.get("passive-recon")))
    record("unset technique is default-deny in the plan",
           "DENIED" in gates.get("surface-inventory", ""),
           str(gates.get("surface-inventory")))
    record("completed coverage marks stage skippable",
           any(s["stage"] == "surface-inventory" and s["needed"] is False
               for s in stages),
           str([(s["stage"], s["coverage"], s["needed"]) for s in stages]))

    bad_cfg = dict(cfg, program_id="shady", verification_status="unverified")
    bad_path = os.path.join(tmp, "shady.json")
    with open(bad_path, "w") as f:
        json.dump(bad_cfg, f)
    rc, out = run_bbx(["plan", "program", bad_path], db_path)
    record("unverified program refused with gate exit 2",
           rc == 2 and "GATE REFUSAL" in out, "rc=%d" % rc)

    rc, out = run_bbx(["research", "summary", "acme", "--json"], db_path)
    summ = json.loads(out) if rc == 0 else {}
    record("research summary assembles XEIRAN state",
           rc == 0 and summ.get("coverage", {}).get("touched") == 2
           and summ.get("findings_by_state") == {"VERIFIED": 1, "LEAD": 1}
           and summ.get("permissions") == {"passive research": "ALLOWED"},
           str(summ)[:200])
    rc, out = run_bbx(["research", "summary", "acme"], db_path)
    record("summary text form works", rc == 0 and "2/17" in out)
    return finish("unit/bbx_plan")

if __name__ == "__main__":
    sys.exit(main())
