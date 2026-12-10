-- Repo-local research DB schema. Mirrors XEIRAN research tables by design.
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at REAL
);
INSERT OR IGNORE INTO schema_migrations(version, applied_at)
    VALUES (1, strftime('%s','now'));

CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    platform TEXT DEFAULT '',
    policy_source TEXT DEFAULT '',
    created_at REAL
);

CREATE TABLE IF NOT EXISTS assets (
    program_id TEXT NOT NULL,
    host TEXT NOT NULL,
    in_scope INTEGER NOT NULL DEFAULT 0,
    first_seen REAL,
    PRIMARY KEY (program_id, host)
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT DEFAULT 'GET',
    params TEXT DEFAULT '',
    UNIQUE (program_id, url, method)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program TEXT NOT NULL,
    asset TEXT NOT NULL,
    title TEXT NOT NULL,
    classification TEXT DEFAULT '',
    state TEXT NOT NULL DEFAULT 'HYPOTHESIS',
    title_hash TEXT NOT NULL UNIQUE,
    record_json TEXT NOT NULL,
    created_at REAL,
    updated_at REAL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    kind TEXT NOT NULL,
    path TEXT DEFAULT '',
    sha256 TEXT NOT NULL,
    redacted INTEGER NOT NULL DEFAULT 1,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS validation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    from_state TEXT, to_state TEXT, reason TEXT DEFAULT '', at REAL
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool TEXT NOT NULL, argv TEXT NOT NULL,
    exit_code INTEGER, status TEXT NOT NULL, at REAL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module TEXT DEFAULT '', tool TEXT DEFAULT '',
    message TEXT NOT NULL, root_cause TEXT DEFAULT '',
    resolution TEXT DEFAULT '', status TEXT DEFAULT 'open', at REAL
);
