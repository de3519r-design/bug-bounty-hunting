# Module: vuln_analysis

**Purpose.** Analysis-form vulnerability research for the directive §7
categories. Each analyser works on data the researcher already holds
(headers, bodies, source, URL lists) and returns observations **with the
validation procedure** required to promote them. Categories needing live
interaction ship method/prohibition notes instead of payloads.

**Hard limits.** No destructive exploits, no takeover/persistence/
exfiltration features, no automated dumping. Observations are leads;
`modules/validation` decides what becomes a finding.

**Coverage map.** XSS (source-sink review), SQLi (manual differential
notes), SSRF (controlled-endpoint proof notes), path traversal, information
disclosure (pattern analysis), security misconfiguration (header analysis),
open redirect (candidate review), file upload, command injection (source
review), IDOR/BOLA/BFLA + privilege escalation + tenant isolation (via
`modules/authz` and `modules/api_research`).

**Tests.** `tests/unit/test_modules.py` (header analysis, disclosure
patterns, redirect candidates, XSS sinks) on fixtures only.
