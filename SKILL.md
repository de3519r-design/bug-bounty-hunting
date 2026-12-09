---
name: bug-bounty-hunting
description: "Scope-gated bug bounty hunting workflow with the vetted local toolset (ProjectDiscovery suite, ffuf, dalfox, sqlmap, gitleaks, trufflehog, trivy, amass, kiterunner, semgrep, wafw00f). Use BEFORE any recon or testing against a HackerOne/Bugcrowd/Intigriti/self-hosted program: it forces the scope-and-automation-policy gate first, runs passive recon before active checks, treats all scanner output as unverified leads, and encodes the standing rules (Agoda prohibits automated scanning; the assistant drafts reports in English and the user submits personally)."
---

# Bug Bounty Hunting — Scope Gate, Tool Map & Hard Boundaries

Toolset installed 2026-12-10 from official releases only (see
`~/workspace/bugbounty/tools/INSTALL-LOG.md`). Pipeline wrapper:
`~/workspace/bugbounty/hunt.sh`. The user's verification standard (never claim
a finding before real reproduction) applies throughout.

## 0. The scope gate — FIRST, before ANY tool runs

No exceptions, no "quick look" before this gate:

1. Open the program's **official page** (HackerOne / Bugcrowd / Intigriti /
   the program's own site) **this session** and record, in the hunt notes:
   - In-scope assets (exact domains/wildcards/apps) and **out-of-scope** list.
   - **Automation policy** — is automated scanning allowed at all? At what
     rate? With which templates/techniques excluded?
   - **Required identifier** — e.g. on HackerOne, where the program requires
     it, requests must carry the identifier `hackerone-zetysvfq`
     (User-Agent / header). Set `HUNT_USER_AGENT=hackerone-zetysvfq` for
     hunt.sh runs against such a program.
   - Rate limits, safe-harbour terms, disclosure policy, bounty table.
2. **If the program prohibits automated scanning, the tools in this skill are
   NOT used against it.** Verified example from our own history: **Agoda**
   (HackerOne) prohibits automated security testing/scanning — testing there
   is manual, slow, browser-based, with self-provisioned test accounts only,
   per `~/workspace/xeirann/agoda/IDOR-PLAN.md`. A program rule always beats
   this skill's pipeline.
3. Build the scope file from the official scope ONLY — one in-scope domain
   per line. Never add a domain because it "belongs to the same company";
   ownership is not authorisation.
4. Estimate **P(pay)** before opening a new program (probability discipline,
   from `opportunity_due_diligence`): prefer programs with a clear published
   bounty table, a scope that fits the toolset, and low duplicate pressure.
   A huge scope with a vague table and thousands of hunters is low-P(pay)
   no matter how famous the brand is. State the estimate in the hunt notes
   before spending testing time.

Only after the gate: `hunt.sh <scope-file> --program-rules-checked`
(dry-run first, read the printed commands, then `--execute`).

## 1. Order of work — passive before active

1. **Passive recon** — `subfinder` (and `amass enum -passive` when a deeper
   passive map is worth it). No packets to the target beyond public data
   sources.
2. **Live-host filtering** — `httpx` over the passive results, still only
   against scope-file domains.
3. **Crawl** — `katana` with field-scope restriction (`-fs rdn`) so the
   crawl cannot wander off the registered in-scope domains.
4. **Conservative active checks** — `nuclei` restricted to
   medium/high/critical severities with `dos,intrusive,fuzz,bruteforce`
   templates excluded, rate-limited (hunt.sh already encodes all of this).
   Anything more aggressive (ffuf sweeps, dalfox active XSS probing, sqlmap)
   is a separate, deliberate step taken only when the program's rules
   explicitly allow that technique — never a pipeline default.
5. **Manual verification** — every candidate is reproduced by hand (see §3).

## 2. Tool map (all under `~/workspace/bugbounty/tools/bin/`)

| Job | Tool | Notes |
|---|---|---|
| Passive subdomain enumeration | `subfinder` | Default first step; passive sources only. |
| Deep attack-surface mapping | `amass` | `enum -passive` first; active mode only if program allows. |
| Live host / tech probing | `httpx` | Scope-file input only; keep `-rate-limit` on. |
| Port scanning | `naabu` | Active technique — only where the program allows port scans; many programs don't. |
| Crawling / endpoint discovery | `katana` | Always with `-fs rdn` scope filter. |
| API route content discovery | `kr` (kiterunner) | Against in-scope API hosts only; route DBs are large — rate-limit. |
| Directory/content fuzzing | `ffuf` | Only where fuzzing is allowed; Agoda-type programs forbid it. |
| Template vulnerability checks | `nuclei` | Conservative severity/tag selection (see §1.4). Templates are leads. |
| XSS probing | `dalfox` | Manual-target mode on endpoints you already understand; not a sweep tool. |
| SQL injection verification | `sqlmap` | Only to confirm a manually-suspected parameter; lowest risk level first; never for data extraction beyond proof. |
| WAF fingerprinting | `wafw00f` | Passive-ish identification before active testing. |
| Secret scanning (code/repos) | `gitleaks`, `trufflehog` | For in-scope source code / public repos of the program; verified secrets only. |
| Dependency/container/code scanning | `trivy`, `semgrep` | For in-scope open-source components and code review programs. |

`hunt.sh` wraps steps subfinder → httpx → katana → nuclei with the scope
gate, rate limits, and a timestamped output dir under
`~/workspace/bugbounty/runs/`. The other tools are run individually and
deliberately, never bulk-chained.

## 3. Scanner output is a LEAD, never a finding

- A tool hit means "worth 10 minutes of manual checking", nothing more.
- A candidate becomes a **finding** only when: reproduced manually with a
  minimal request/response pair, the security impact is demonstrated (not
  theorised), and the affected asset is confirmed in-scope.
- Kill false positives explicitly in the notes (what was checked, why it is
  not exploitable) — they feed the XEIRAN incident/experience log so the
  same dead end is not re-walked.
- Same root cause = **one report**, however many endpoints show it.

## 4. Hard boundaries (never cross, no "just this once")

- **Never test out-of-scope assets.** Not for recon, not "just one request".
- **Never touch real customer data.** Test with self-provisioned accounts
  and planted canary markers (`ZZTEST…` pattern). If a response exposes a
  third party's real data: **STOP immediately**, keep only the minimal
  evidence needed to prove the issue, and do not fetch more.
- No destructive tests, no denial of service, no credential attacks /
  password spraying, no persistence, no data extraction beyond the minimum
  proof of impact.
- No fuzzing, ID sweeping, or automated scanning where the program forbids
  it (check §0 — Agoda is the standing example).
- Respect program rate limits even when the tool could go faster.
- No public disclosure of any finding, ever, outside the program's own
  disclosure process.

## 5. Reporting

- The assistant **drafts** the report in English: title, affected asset,
  in-scope citation, reproduction steps, request/response evidence
  (sanitised), demonstrated impact, severity rationale, remediation hint.
- **THE USER SUBMITS PERSONALLY.** Standing rule: the assistant never
  submits a HackerOne (or any platform) report. The draft is handed over;
  the user files it under their own account (`zetysvfq` on HackerOne).
- One report per root cause; duplicates waste reputation — check the
  program's disclosed reports / known-issues notes before drafting.

## 6. XEIRAN integration

- Register every hunt as a task in the XEIRAN core before testing starts:
  `python3 ~/workspace/xeiran/core/xeiran.py task add "<program> — <objective>" --division security`
  and move it through the state machine as work progresses.
- **Log every meaningful failure as an incident in the same turn it is
  discovered** (`xeiran.py incident add …`): what failed, root cause, and
  the prevention rule — e.g. a program whose rules were misread, a tool
  flag that changed behaviour, a false-positive pattern. Run
  `xeiran.py incident check "<text>"` before repeating a previously-failed
  approach.
- Hunt notes, scope files, and run outputs live under
  `~/workspace/bugbounty/` (per-program subfolder; pipeline runs in
  `~/workspace/bugbounty/runs/`).

## Standing reminders

- Program rules > this skill > tool defaults, in that order.
- A scan that ran is not a finding; a finding is not a report; a report is
  not a payout. Name the exact stage reached.
- When a new failure teaches a new rule, append it to the
  `opportunity_due_diligence` ledger and the XEIRAN incident DB in the
  same turn.
