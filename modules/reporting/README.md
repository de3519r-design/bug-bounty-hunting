# Module: reporting

**Purpose.** Professional report generation on top of `lib/report.py`:
Markdown and JSON (lib), plus CSV finding inventories and a standalone HTML
rendering (this module). Severity-tier templates live in `templates/reports/`.

**Refusals inherited from lib/report.py.** A report is generated only for
VERIFIED-or-later findings. CVSS and expected bounty are printed only when
the record carries them — otherwise "not assessed". Severity is never
inflated to chase a bounty; justification must come from the record.

**Tests.** `tests/unit/test_validation.py` (report refusal for unverified),
`tests/acceptance/test_workflow.py` (end-to-end report from a fixture).
