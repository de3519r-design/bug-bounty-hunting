# bug-bounty-hunting

A small field kit for bug bounty work, built around one rule: read the program policy before you touch a scanner.

## What's in here

- `hunt.sh` — a guarded recon pipeline (subfinder → httpx → katana → nuclei). It refuses to run without an explicit scope file and a flag confirming you have read the program's rules. Dry-run is the default; it prints exactly what it would do and touches nothing until you say `--execute`.
- `SKILL.md` — the working method behind the script: scope gate first, passive recon before active testing, scanner output treated as a lead and never as a finding, and a hard stop the moment a response shows somebody else's data.

## Why the guards exist

Programs differ. Some welcome automated scanning with a rate cap, some ban it outright and will disqualify tool reports on sight. The script cannot know which program you are working on, so it makes you prove you checked. That one habit has already saved more time than any single tool in the chain.

## Tools it drives

subfinder, httpx, katana and nuclei (ProjectDiscovery), with ffuf, dalfox, sqlmap, amass and kiterunner kept on the bench for the jobs they are actually good at. Everything is rate-limited, and every run lands in its own timestamped output folder.

## License

MIT. Take it, fork it, fix it.
