# Module: reconnaissance

**Purpose.** Asset/DNS/HTTP intelligence: DNS resolution and record hints,
single-request HTTP probing with redirect/status/header metadata, header
technology fingerprinting, security-header inventory, endpoint normalisation
and deduplication, JavaScript endpoint extraction, scope matching (via
`core/scope.py`).

**Mode / permissions.** `active` — HTTP probing requires a GatePass from
`core.permissions` for the target program. Importing the module performs no
network traffic. DNS helpers are passive lookups.

**Inputs / outputs.** Hostnames and URLs in; plain dicts/lists out (JSON-
serialisable), suitable for `core/db.py` and CSV/JSON/Markdown export via
`scripts/recon/recon_exporter.py`.

**Known limits.** Full DNS record types (TXT/MX/NS) are not available from
the Python stdlib; use the amass/subfinder adapters for those, subject to
their sandbox statuses. Certificate-transparency discovery in this
environment uses the CT-log fallback documented in SKILL.md (subfinder's
passive sources are egress-blocked, XEIRAN incident #4).

**Tests.** `tests/unit/test_modules.py` (extraction, normalisation,
fingerprinting, header report) and `tests/integration/test_recon_mock.py`
(probing against the local mock server).

**Example.** `python3 scripts/recon/endpoint_collector.py --help`
