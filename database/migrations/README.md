# Migrations

Migrations are numbered SQL files applied in order by `core/db.py`.
Migration 001 is `../schema.sql` (kept at the database/ root because
`core/db.py` references it there). Future migrations go in this directory
as `NNN_description.sql` and must be additive; never edit an applied
migration — the rollback drill discipline from the XEIRAN skill registry
applies here too.
