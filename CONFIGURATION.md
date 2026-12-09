# Configuration

All framework configuration is JSON in `config/` (a YAML subset parsed by
the standard library — there is no PyYAML dependency):

| File | Contents |
|---|---|
| `config/default.json` | concurrency, timeouts, retry policy, log limits, data dirs |
| `config/tools.json` | tool registry: mode (passive/active/local) + measured sandbox status |
| `config/rate-limits.json` | rate defaults + burst-compensation note (program cap always wins) |
| `config/severity.json` | severity tiers and justification guidance |
| `config/logging.json` | log format and redaction keys |
| `config/program-template.json` | per-program config template (copy of examples/program-config.json) |

## Per-program configs

One JSON per program, kept OUTSIDE this repo in real use. Required shape is
defined by `core/config.py: validate_program_config` and exemplified in
`examples/program-config.json`. A program config records: official policy
source + verification date, verification status, scope roots/patterns,
excluded-hosts file, allowed/prohibited tools and techniques, the numeric
per-host rate cap, and the required User-Agent/headers. Values come only
from the program's verified official policy — never invented, never shared
across programs.

Validate any config with `bash scripts/validate_config.sh <file>`.
