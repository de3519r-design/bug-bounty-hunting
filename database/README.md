# Database

`schema.sql` is the single migration (v1) for the repo-local SQLite research
DB, applied by `core/db.py: ResearchDB.migrate()`. The schema deliberately
mirrors XEIRAN's research tables (programs, assets, findings + validation
history, tool runs, incidents) with the same finding state names and the same
dedupe hash — `sha256(normalised program|asset|title)` — so records can move
between the two stores without translation. XEIRAN stays the system of
record for live engagements; this DB is the portable copy the framework's
modules and tests run against.

Rules:
- The DB file lives under `data/` (git-ignored). Never commit a live DB.
- No raw credentials, cookies, or third-party personal data — evidence rows
  store hashes and redacted-file paths only (see `modules/evidence/`).
- Backup/restore: `scripts/backup.sh` / `scripts/restore.sh` (SQLite file
  copy while no writer is active, with an integrity check on restore).
