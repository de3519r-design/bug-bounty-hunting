# Wrappers

`hunt.sh` (repo root) is the gated pipeline wrapper: subfinder -> httpx ->
nuclei with the P0 policy gate, measured rate model, and per-program configs.
Module-level wrappers live in `scripts/` (recon/, analysis/, validation/,
reporting/, management/, xeiran/). No additional wrapper scripts are kept
here to avoid duplicating those entry points.
