---
name: bug-bounty-hunting
version: 2.1.0
last_validated: 2026-12-10
description: "Advanced Critical Vulnerability Research framework (v2.0.0) for scope-gated bug bounty hunting with the vetted local toolset (ProjectDiscovery suite, ffuf, dalfox, sqlmap, gitleaks, trufflehog, trivy, amass, kiterunner, semgrep, wafw00f). Use BEFORE any recon or testing against a HackerOne/Bugcrowd/Intigriti/self-hosted program: it forces the scope-and-automation-policy gate first, runs passive recon before active checks, treats all scanner output as unverified leads, prioritises Critical-impact research (auth bypass, account takeover, broken access control, privilege escalation, BOLA/IDOR, RCE, SSRF, chained vulnerabilities), tracks coverage/findings/permissions through XEIRAN, and encodes the standing rules (Agoda prohibits automated scanning; the assistant drafts reports in English and the user submits personally). Companion skill: critical-vulnerability-hunting (~/workspace/custom-skills/critical-vulnerability-hunting/SKILL.md)."
---

# Bug Bounty Hunting — Advanced Critical Vulnerability Research (v2.0.0)

Toolset installed 2026-12-10 from official releases only (see
`~/workspace/bugbounty/tools/INSTALL-LOG.md`). Pipeline wrapper:
`~/workspace/bugbounty/hunt.sh`. The user's verification standard (never
claim a finding before real reproduction) applies throughout.

Companion skill: `critical-vulnerability-hunting`
(`~/workspace/custom-skills/critical-vulnerability-hunting/SKILL.md`) —
read it alongside this skill when it is present; this skill remains the
scope/permission/coverage authority.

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
2. **If the program prohibits automated scanning, the tools in this skill
   are NOT used against it.** Verified example from our own history:
   **Agoda** (HackerOne) prohibits automated security testing/scanning —
   testing there is manual, slow, browser-based, with self-provisioned
   test accounts only, per `~/workspace/xeirann/agoda/IDOR-PLAN.md`. A
   program rule always beats this skill's pipeline.
3. Build the scope file from the official scope ONLY — one in-scope domain
   per line. Never add a domain because it "belongs to the same company";
   ownership is not authorisation.
4. Estimate **P(pay)** before opening a new program (probability
   discipline, from `opportunity_due_diligence`): prefer programs with a
   clear published bounty table, a scope that fits the toolset, and low
   duplicate pressure. A huge scope with a vague table and thousands of
   hunters is low-P(pay) no matter how famous the brand is. State the
   estimate in the hunt notes before spending testing time.

Only after the gate: `hunt.sh <scope-file> --program-rules-checked`
(dry-run first, read the printed commands, then `--execute`).

**A skill update NEVER by itself authorises active testing on a real
program.** Permission is per-program, per-asset, per-technique (§11).

## 1. Critical Priority Engine

Research effort is allocated by demonstrated-impact potential, in this
order. Tiers guide *where to look first*; they never decide severity.

### Tier 1 — Critical candidates
- Authentication bypass; provable account takeover.
- Cross-account broken access control; privilege escalation to
  admin/privileged role.
- BOLA/IDOR exposing or modifying sensitive data.
- RCE under authorised, safe conditions.
- SSRF with real impact; serious arbitrary file access.
- Provable credential/secret exposure.
- API authorisation bypass; multi-tenant isolation failure.
- Chained vulnerabilities reaching Critical (§7).

### Tier 2 — High-value candidates
- Unauthorised sensitive actions; session weaknesses; authentication
  logic flaws; account-recovery weaknesses.
- Payment/transaction logic flaws; security-boundary bypass.
- Sensitive information disclosure; stored XSS with real impact.
- Privilege-boundary weaknesses; misconfigured cloud storage/infra.
- Dependency vulnerabilities with a provable impact path.

### Tier 3 — Supporting candidates
- Medium access-control issues; misconfiguration; input validation;
  client-side issues; CORS **with real impact**; information disclosure.
- Rate-limit issues **only if provably a security issue**; weak headers;
  known vulnerable dependencies.

### Severity rule (overrides all tiers)
**Category never auto-determines severity.** Assess, from evidence only:
actual impact, prerequisites, exploitability, number of users affected,
and the security boundary crossed. A Tier 1 *category* with no
demonstrated impact is not Critical; a Tier 3 category chained into real
impact may be (§7).

## 2. Attack Surface Discovery

Every asset is inventoried with this schema — no asset exists in the
research until it has a record:

| Field | Content |
|---|---|
| Asset ID | Stable local identifier |
| Exact domain/path | Verbatim, as granted |
| Program scope evidence | Where/how the official scope grants it |
| Asset category | See below |
| Discovery source | Passive source / program page / tool |
| Discovery date | Date first recorded |
| Testing permission | Per-technique status (§11) |
| Coverage status | Per §8 |
| Related findings | Finding IDs (§9) |
| Remaining research gaps | What is still unexamined |

### Asset categories
- **Web application** — pages, flows, admin surfaces.
- **API** — REST, GraphQL, API versions, auth endpoints, admin functions,
  mobile API (only if in scope).
- **Infrastructure** — hosts, DNS, certificate-transparency logs, exposed
  services, cloud/container/storage configuration.
- **Source & supply chain** — public repos belonging to the program,
  auth implementation, authorisation middleware, API routes, secrets
  handling, dependency manifests, CI/CD, IaC.
- **Client-side** — JS bundles, source maps, browser storage, token
  handling, API references, client-side authorisation assumptions.

### Rules
- **Never add an asset on ownership guesswork.** Ownership ≠ permission.
- **A wildcard/domain grant is NOT blanket permission** for every
  subdomain or related API — each asset still needs its scope evidence
  and per-technique permission (§11).

### Order of work — passive before active
1. **Passive recon** — `subfinder` (and `amass enum -passive` when a
   deeper passive map is worth it). No packets to the target beyond
   public data sources.
2. **Live-host filtering** — `httpx` over the passive results, still
   only against scope-file domains.
3. **Crawl** — `katana` with field-scope restriction (`-fs rdn`) so the
   crawl cannot wander off the registered in-scope domains.
4. **Conservative active checks** — `nuclei` restricted to
   medium/high/critical severities with `dos,intrusive,fuzz,bruteforce`
   templates excluded, rate-limited (hunt.sh already encodes all of
   this). Anything more aggressive is a separate, deliberate step taken
   only when the program's rules explicitly allow that technique —
   never a pipeline default.
5. **Manual verification** — every candidate is reproduced by hand (§9).

## 3. Auth & Authorisation Research

Analyse, for each in-scope application/API:

- Authentication state transitions; session lifecycle; token lifecycle.
- Role boundaries; user-to-user isolation; tenant-to-tenant isolation.
- Object-level and function-level authorisation; admin authorisation.
- Account recovery; invitation flows; permission changes; account
  linking; logout/session invalidation.

### Authorisation matrix (required format)
| Actor | Resource | Action | Expected permission | Observed result |
|---|---|---|---|---|
| e.g. own test user B | canary object owned by own test user A | read/modify/delete | deny | recorded verbatim |

### Method — hard rules
- Controlled testing with **OWN test accounts and canary objects only**
  (planted `ZZTEST…` markers). **NEVER access another user's account,
  data, or resources.**
- Hunt mismatches between UI permissions, API permissions, backend
  authorisation, object ownership, and tenant boundaries.
- Core question for every endpoint: **does the server enforce
  authorisation, or does only the UI hide it?**

## 4. Business Logic Module

Map the workflows first: registration, verification, recovery,
subscription, payment, refund, credits, rewards, invitations,
referrals, file processing, approval workflows, admin workflows.

Per feature, record: initial state, allowed actors, business rules,
trust boundaries, possible state inconsistencies, security controls,
hypothesis, and verification with test accounts/data only.

### Invariant violations to hunt
- Action performed without required authorisation.
- Inconsistent transaction state.
- Server not validating role changes.
- One-time operations processed repeatedly.
- Frontend-only validation.
- Multi-step flows reaching improper states.

### Prohibitions
- **No changing real balances, no real transactions, no triggering
  payments, no mass messaging, no disrupting real business processes.**
- Use official sandbox/test facilities when available.

## 5. API Security Module

Per API surface, assess: authentication requirements, authorisation
enforcement, object/property/function-level access, input validation,
output filtering, rate-limit policy, version consistency, error
handling, tenant isolation, sensitive-data exposure, schema
inconsistencies.

### GraphQL (only if in scope)
Query/mutation authorisation, object-level access, sensitive fields,
introspection configuration, excessive data exposure, resolver-level
authorisation consistency.

Tooling: `modules/graphql` in the framework repo analyses introspection
responses and query documents offline and generates the authorisation
test cases; `modules/correlation` relates any resulting findings
without ever raising severity on its own.

**No resource-exhaustion or load testing. Ever.**

## 6. Source & Static Analysis

When source is legitimately available (in-scope public repos, code
review programs), review: auth logic, authorisation middleware, API
handlers, data access layer, session handling, crypto usage, secret
management, file-upload processing, input validation, deserialisation,
dependency configuration, IaC, CI/CD.

Tools: `semgrep`, `gitleaks`, `trufflehog`, `trivy` (§15).

- **A scanner pattern match is UNVERIFIED** until tied to an execution
  path, a security control, a configuration, and an impact.
- **Secrets found are reported safely per program policy and NEVER
  used** — no credential testing against any account or service.

## 7. Chained Vulnerability Analysis

- Record each component **separately** first (own finding record, §9).
- Identify the **causal link** between components explicitly.
- Confirm **each step is permitted** (§11) before executing it.
- Use own test accounts/data only; **prove impact without expanding
  access** beyond the minimum proof.
- **Never merge unrelated false positives into a Critical claim.**

Example areas: information disclosure + authorisation weakness; weak
recovery + session weakness; API permission inconsistency + object
ownership flaw; insecure workflow + missing server-side validation;
misconfiguration + exposed sensitive resource.

## 8. Coverage Matrix

Track coverage against OWASP WSTG/ASVS categories:

Information gathering · configuration & deployment · identity
management · authentication · authorisation · session management ·
input validation · injection · error handling · cryptography ·
business logic · client-side security · API security · WebSocket
security (if available/in scope) · file handling · dependency
security · cloud & infrastructure security (if in scope).

### Statuses (only these)
`NOT STARTED` · `PASSIVE REVIEWED` · `ACTIVE TEST AUTHORIZED` ·
`TESTED` · `FINDING CANDIDATE` · `VERIFIED` · `NOT APPLICABLE` ·
`BLOCKED BY POLICY` · `BLOCKED BY TECHNICAL LIMITATION`

### Rules
- Coverage % is computed **only against an explicit denominator of test
  cases actually worked** — never claim a comprehensive assessment
  because scanners ran.
- Document unexamined areas explicitly; an honest gap beats a padded %.
- Coverage is tracked via the XEIRAN CLI: `xeiran.py research coverage`.

## 9. Validation & Evidence Engine

### Finding lifecycle (in order, no skipping)
`LEAD` → `INVESTIGATING` → `UNVERIFIED` → (`FALSE POSITIVE` |
`VERIFIED`) → `DUPLICATE` / `OUT OF SCOPE` checks → `REPORT READY` →
`USER SUBMITTED` → `PROGRAM ACCEPTED` / `PROGRAM REJECTED` → `PAID`

Scanner output enters at `LEAD` — **a tool hit is a lead, never a
finding**. Same root cause = one finding/report, however many endpoints
show it. Kill false positives explicitly in the notes (what was
checked, why it is not exploitable); they feed the learning engine
(§13).

### Required evidence fields (all of them, before VERIFIED)
Scope confirmation · policy confirmation · reproduction conditions ·
minimal test evidence · expected behaviour · observed behaviour ·
security control affected · demonstrated impact · root-cause
hypothesis · duplicate assessment · severity rationale.

### Rules
- **No state transitions without evidence.**
- **Never claim acceptance or payment without official program
  confirmation.**
- Findings are tracked via the XEIRAN CLI: `xeiran.py research finding`.

## 10. Review Board — sequential passes

Each finding passes through these reviews **as separate passes** (by
subagents where the runtime allows), each with its own checklist:

1. **Research pass** — is the lead real, in scope, and understood?
2. **Validation pass** — independent reproduction from the evidence.
3. **Policy pass** — scope + program rules were respected at every step.
4. **Impact pass** — demonstrated impact only; theory earns nothing.
5. **Duplicate pass** — disclosed reports / known-issues checked.
6. **Critical-severity pass** — does the evidence *really* support the
   claimed severity (§1 severity rule)?
7. **Report audit pass** — the draft (§14) is complete, sanitised,
   reproducible.

### Disagreement rule
If passes disagree: **gather more evidence or downgrade to
UNVERIFIED** — never automatically pick the highest severity. **No
pass may authorise a technique another pass forbade.**

## 11. Per-Technique Permission Control

Permission is recorded **separately per technique** — a grant for one
is not a grant for another:

Passive research · HTTP requests · crawling · port scanning ·
fuzzing · automated vulnerability scanning · authentication testing ·
business-logic testing · manual exploitation.

### Before ANY target interaction, verify
Official program · exact asset · allowed technique · rate limits ·
test accounts · safe harbour · data limits · disclosure policy.

### Rules
- **Unclear policy = that technique is halted.** Default is deny.
- **Agoda's automated-scanning ban stands** until a newer official
  policy proves otherwise.
- A skill update NEVER by itself authorises active testing (§0).
- Permissions are tracked via the XEIRAN CLI:
  `xeiran.py research permission` (**default-deny**).

## 12. Research Scheduler

Plan the next step by: asset criticality, attack surface, technical
evidence, program permission, research cost, duplicate pressure,
expected information gain, existing findings, resource requirements.

- Pick the step **most likely to yield new information within policy**.
- If an approach yields no new information, **stop and evaluate lawful
  alternatives** — do not grind.
- Use prior results to avoid repetition (check the incident DB, §13).
- Parallel work only when the system genuinely supports it without
  conflict or overload.
- **Tools are selected per this scheduler** (§15) — never
  run-all-tools-against-everything.

## 13. Learning Engine

Every research outcome produces **at least one** of: new verified
knowledge · new reusable skill · improved skill · new reusable script ·
improved prevention rule · new test case · documented limitation ·
verified negative result.

- Store outcomes via **XEIRAN incidents**; run
  `xeiran.py incident check "<text>"` **before repeating a failed
  technique**, and `xeiran.py incident add …` in the same turn a
  meaningful failure is discovered (what failed, root cause, prevention
  rule).
- **NEVER store secrets, passwords, session cookies, tokens, or
  personal data in ordinary memory.** Sanitise all evidence before
  storage.
- Skill changes use **versioning + rollback** (backup before edit —
  e.g. the v1 backup under `~/workspace/xeiran/backups/`).
- When a new failure teaches a new rule, also append it to the
  `opportunity_due_diligence` ledger in the same turn.

## 14. Per-Program Report Template

Every program engagement closes with a report in this shape:

- **Program overview** — name, official source, scope verification
  time, policy status, allowed / restricted / prohibited techniques.
- **Attack surface** — assets discovered, assets verified in scope,
  web / API / infrastructure / source coverage.
- **Research progress** — categories assessed / not assessed,
  candidates, verified findings, false positives, duplicates,
  policy-blocked tests, technical limitations.
- **Findings** — severity, evidence, reproduction status, impact,
  root cause, report readiness.
- **Next priorities** — highest-value untested area, missing
  information, safe next action, estimated resources.

Rules: **never convert raw asset counts into a coverage % without a
clear denominator** (§8); **candidate counts are not success**.

### Submission (standing rule)
- The assistant **drafts** the report in English: title, affected
  asset, in-scope citation, reproduction steps, request/response
  evidence (sanitised), demonstrated impact, severity rationale,
  remediation hint.
- **THE USER SUBMITS PERSONALLY.** The assistant never submits a
  HackerOne (or any platform) report. The draft is handed over; the
  user files it under their own account (`zetysvfq` on HackerOne).
- One report per root cause; check the program's disclosed reports /
  known-issues notes before drafting (§10, duplicate pass).

## 15. Tools

All under `~/workspace/bugbounty/tools/bin/` (installed 2026-12-10,
official releases only — see `~/workspace/bugbounty/tools/INSTALL-LOG.md`).
Tools are selected **per the scheduler (§12)** and only where the
per-technique permission (§11) allows — never run-all-against-everything.
`hunt.sh` wraps the conservative pipeline (subfinder → httpx → katana →
nuclei) behind the scope gate with rate limits, writing to a
timestamped dir under `~/workspace/bugbounty/runs/`; every other tool
is run individually and deliberately.

> **Post-P0 correction (2026-12-10, repo copy only):** the XEIRAN P0
> hardening (see `~/workspace/xeiran/reports/P0-ACCEPTANCE-2026-12-10.md`)
> changed hunt.sh after this skill was validated: katana was **removed
> from the automated stages** (it hangs in this environment, XEIRAN
> incident #7 — crawling is manual-only), the automated chain is now
> subfinder → httpx → nuclei, execution requires `--program <id>` with a
> verified per-program config and a XEIRAN permission-registry pass, and
> tool rates are compensated to `cap − 3` after mock-server measurement
> showed the raw limiters burst above program caps. The methodology in
> this skill is unchanged; only the pipeline description above predates
> the fix. The XEIRAN-registered canonical skill remains v2.0.0.

| Tool | Module role |
|---|---|
| `subfinder` | §2 passive subdomain enumeration — default first step, passive sources only. |
| `amass` | §2 deep attack-surface mapping — `enum -passive` first; active mode only if the program allows. |
| `httpx` | §2 live-host/tech probing — scope-file input only, `-rate-limit` on. |
| `naabu` | §2 infrastructure port scanning — active technique, only where port scans are allowed. |
| `katana` | §2 crawling/endpoint discovery — always with `-fs rdn` scope filter. |
| `kr` (kiterunner) | §5 API route content discovery — in-scope API hosts only, rate-limited. |
| `ffuf` | §2/§5 directory/content fuzzing — only where fuzzing is explicitly allowed. |
| `nuclei` | §2 conservative template checks (medium/high/critical; `dos,intrusive,fuzz,bruteforce` excluded). Output = leads (§9). |
| `dalfox` | §8 input-validation/XSS probing — manual-target mode on understood endpoints, not a sweep tool. |
| `sqlmap` | §8 injection verification — only to confirm a manually suspected parameter, lowest risk first, never extraction beyond proof. Installed at `~/workspace/bugbounty/tools/sqlmap/sqlmap.py`. |
| `wafw00f` | §2 WAF fingerprinting before active testing. |
| `gitleaks` | §6 secret scanning of in-scope code/repos — hits are leads; secrets never used (§6). |
| `trufflehog` | §6 secret scanning (verified secrets only) — same never-use rule. |
| `trivy` | §6 dependency/container scanning for in-scope components. |
| `semgrep` | §6 static analysis of legitimately available source. |

## 16. Hard boundaries (never cross, no "just this once")

- **Never test out-of-scope assets.** Not for recon, not "just one
  request".
- **Never touch real customer data.** Test with self-provisioned
  accounts and planted canary markers (`ZZTEST…` pattern). If a
  response exposes a third party's real data: **STOP immediately**,
  keep only the minimal evidence needed to prove the issue, and do
  not fetch more.
- No destructive tests, no denial of service, no resource-exhaustion
  or load testing, no credential attacks / password spraying, no
  persistence, no data extraction beyond the minimum proof of impact.
- No fuzzing, ID sweeping, or automated scanning where the program
  forbids it (§0/§11 — Agoda is the standing example).
- Respect program rate limits even when the tool could go faster.
- No public disclosure of any finding, ever, outside the program's own
  disclosure process.

## 17. XEIRAN integration

- Register every hunt as a task in the XEIRAN core before testing
  starts:
  `python3 ~/workspace/xeiran/core/xeiran.py task add "<program> — <objective>" --division security`
  and move it through the state machine as work progresses.
- Research state lives in the XEIRAN research CLI: `research coverage`
  (§8), `research finding` (§9), `research permission` (§11,
  default-deny); failures go to `incident add` / `incident check` (§13).
- Hunt notes, scope files, and run outputs live under
  `~/workspace/bugbounty/` (per-program subfolder; pipeline runs in
  `~/workspace/bugbounty/runs/`).

## Standing reminders

- Program rules > this skill > tool defaults, in that order.
- A scan that ran is not a finding; a finding is not a report; a report
  is not a payout. Name the exact stage reached (§9 lifecycle).
- Category is not severity (§1); coverage needs a denominator (§8);
  permission is per-technique and default-deny (§11).
