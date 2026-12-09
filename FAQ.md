# FAQ

**Is this an automated vulnerability scanner?** No. It is a research
framework: gated recon, analysis modules, a strict validation engine, and
reporting. Scanner output is treated as a lead, never a finding.

**Can it run against any website?** Only against assets explicitly in a
verified program's scope, through the policy gate. Default is DENIED.

**Does it need API keys?** No. Every feature runs locally. No key is
requested, stored, or transmitted anywhere in this repo.

**Why are katana/naabu "UNAVAILABLE"?** Measured in this sandbox: katana
hangs with zero requests even against localhost; naabu's raw-socket scans
hang. The adapters report that instead of faking success.

**Who submits reports to programs?** The researcher, personally. The
framework prepares reports; it never submits them.
