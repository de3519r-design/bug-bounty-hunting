# Installation

## Requirements

- Ubuntu (developed on 24.04), Python 3.10+ (tested 3.12.3), Bash 5.
- No pip dependencies: the framework is Python standard library only.
- Optional: the 15 external tools in `~/workspace/bugbounty/tools/bin`
  (the framework reports their health honestly; it downloads none of them).

## Install

    git clone https://github.com/de3519r-design/bug-bounty-hunting
    cd bug-bounty-hunting
    bash install.sh            # idempotent; verifies layout, creates data dirs

## Verify

    bash scripts/doctor.sh
    bash scripts/run_tests.sh  # full local suite; all targets are fixtures

## Update

    bash scripts/update.sh     # tool health + full suite

## Uninstall

Remove the cloned directory. Runtime data lives in `data/` inside it;
back it up first with `bash scripts/backup.sh` if you need the research DB.
Nothing is installed system-wide; no services, no cron, no PATH changes.
