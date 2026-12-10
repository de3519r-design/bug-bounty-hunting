# External tools

The 15 security tools are integrated through `tools/adapters/` (one adapter
per tool, argv-list construction, timeouts, honest statuses). Binaries live
outside this repo in `~/workspace/bugbounty/tools/bin`; this repo contains
no tool binaries and downloads none at install time.
