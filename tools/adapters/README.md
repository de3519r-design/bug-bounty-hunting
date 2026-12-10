# Tool adapters

One adapter per installed tool (15). Every adapter implements the
`BaseAdapter` contract: availability, version detection, input validation,
argv-list command construction (never shell strings), timeout-bounded
execution, output parsing, error classification, and a passive/active/local
classification from `config/tools.json`.

**Gate rule.** Adapters whose mode is `active` refuse to run without a
`GatePass` object issued for that exact tool by `core/permissions.py`.
There is no override flag.

**Honest sandbox statuses** (encoded in `base.KNOWN_LIMITS`, surfaced by
`health()` and `lib/recon_check.py`): katana UNAVAILABLE (hangs, incident
#7), naabu UNAVAILABLE (raw sockets), subfinder LIMITED (egress, incident
#4), nuclei LIMITED (0 templates installed). An adapter reporting
UNAVAILABLE raises `ToolUnavailable` instead of pretending to run.
