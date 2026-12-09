# Troubleshooting

| Symptom | Cause / action |
|---|---|
| `REFUSED: program is unverified` | The program config's verification_status is `unverified`. Verify the policy from the official page first. |
| `null rate cap refused` | Requesting stages need a numeric cap from the program's policy. If the policy states none, requesting stages stay closed — that is intended. |
| katana stage refused | katana hangs in this sandbox (XEIRAN incident #7) and is removed from automated stages. Crawling is manual-only. |
| subfinder returns nothing | Sandbox egress blocks its passive sources (incident #4). Use the CT-log fallback described in SKILL.md. |
| nuclei finds nothing | Zero templates are installed in this sandbox; the adapter reports LIMITED. |
| XEIRAN registry errors in the gate | Check `python3 scripts/xeiran/integration_health.py`; the gate fails closed while the registry is unreachable. |
| Tests fail after an upgrade | Run `bash scripts/update.sh` and read the first failing suite's output; do not disable tests. |
