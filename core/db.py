"""Repo-local research database (SQLite).

This DB MIRRORS the XEIRAN research tables (programs, assets, coverage,
findings, permissions) so the two stores interoperate: same state names,
same dedupe hash (sha256 of normalised program|asset|title). XEIRAN remains
the system of record for live engagements; this DB is the portable,
repo-local copy used by the framework's own modules and tests.
Schema + migrations live in database/schema.sql.
"""
import hashlib, json, os, sqlite3, time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = os.path.join(REPO, "database", "schema.sql")

def dedupe_hash(program, asset, title):
    norm = "|".join(s.strip().lower() for s in (program, asset, title))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()

class ResearchDB:
    def __init__(self, path):
        self.path = path
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")

    def migrate(self, schema_path=None):
        with open(schema_path or SCHEMA, encoding="utf-8") as fh:
            self.conn.executescript(fh.read())
        self.conn.commit()
        return self.schema_version()

    def schema_version(self):
        row = self.conn.execute(
            "SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        return row["v"] if row else None

    # -- programs / assets -------------------------------------------------
    def add_program(self, program_id, platform="", policy_source=""):
        self.conn.execute(
            "INSERT OR IGNORE INTO programs(program_id, platform, policy_source, created_at)"
            " VALUES (?,?,?,?)", (program_id, platform, policy_source, time.time()))
        self.conn.commit()

    def add_asset(self, program_id, host, in_scope):
        self.conn.execute(
            "INSERT OR IGNORE INTO assets(program_id, host, in_scope, first_seen)"
            " VALUES (?,?,?,?)", (program_id, host, 1 if in_scope else 0, time.time()))
        self.conn.commit()

    def assets(self, program_id):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM assets WHERE program_id=? ORDER BY host", (program_id,))]

    # -- findings ----------------------------------------------------------
    def add_finding(self, record):
        """Insert a finding; returns (id, created). Duplicate hash -> (existing_id, False)."""
        h = dedupe_hash(record["program"], record["asset"], record["title"])
        row = self.conn.execute("SELECT id FROM findings WHERE title_hash=?", (h,)).fetchone()
        if row:
            return row["id"], False
        cur = self.conn.execute(
            "INSERT INTO findings(program, asset, title, classification, state,"
            " title_hash, record_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (record["program"], record["asset"], record["title"],
             record.get("classification", ""), record.get("state", "HYPOTHESIS"),
             h, json.dumps(record, ensure_ascii=False), time.time(), time.time()))
        self.conn.commit()
        return cur.lastrowid, True

    def set_finding_state(self, finding_id, state, reason=""):
        row = self.conn.execute("SELECT state FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not row:
            raise KeyError("finding %s not found" % finding_id)
        self.conn.execute("UPDATE findings SET state=?, updated_at=? WHERE id=?",
                          (state, time.time(), finding_id))
        self.conn.execute(
            "INSERT INTO validation_history(finding_id, from_state, to_state, reason, at)"
            " VALUES (?,?,?,?,?)", (finding_id, row["state"], state, reason, time.time()))
        self.conn.commit()

    def findings(self, program=None):
        q = "SELECT * FROM findings"
        args = ()
        if program:
            q += " WHERE program=?"; args = (program,)
        return [dict(r) for r in self.conn.execute(q + " ORDER BY id", args)]

    # -- tool runs ---------------------------------------------------------
    def log_tool_run(self, tool, argv, exit_code, status):
        self.conn.execute(
            "INSERT INTO tool_runs(tool, argv, exit_code, status, at) VALUES (?,?,?,?,?)",
            (tool, json.dumps(argv), exit_code, status, time.time()))
        self.conn.commit()

    def close(self):
        self.conn.close()
