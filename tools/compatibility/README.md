# Compatibility notes

- Python 3.10+ (developed/tested on 3.12.3, Ubuntu 24.04). Standard library only.
- Bash 5 for `hunt.sh` and `scripts/*.sh`.
- Tool binaries are expected in `~/workspace/bugbounty/tools/bin`
  (override per-adapter with `bin_dir=`). sqlmap is the exception: it runs
  as `tools/sqlmap/sqlmap.py` from the tools checkout.
- katana and naabu do not work in this sandbox (see adapters README);
  the framework reports that instead of hiding it.
