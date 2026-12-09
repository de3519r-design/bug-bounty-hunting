---
name: critical-vulnerability-hunting
description: "Critical-severity vulnerability research method: impact-first triage of the classes that credibly reach Critical (cross-tenant IDOR/BOLA, privilege escalation, SSRF to cloud metadata/internal services, auth bypass and session flaws, API authorization/tenant confusion, RCE-adjacent upload/parser chains, stored XSS with admin or tenant-wide impact). Use AFTER the bug-bounty-hunting scope gate has passed and a program's policy is verified, when the objective is a small number of manually validated, high-impact hypotheses instead of broad scanning. Severity is claimed from demonstrated impact only."
---

# Critical Vulnerability Hunting — Impact-First Research Method

This skill sits **on top of** `bug-bounty-hunting`. That skill's scope gate
(§0), hard boundaries (§4), and reporting rules (§5) apply in full and are
never repeated or weakened here. This skill only adds the method for hunting
the small set of vulnerability classes that credibly reach **Critical**.

## 0. Preconditions — check before any hypothesis work

1. **Policy verified this session** (per `bug-bounty-hunting` §0), including
   the program's rate cap, required identifier/User-Agent, and which
   techniques are allowed. A wrapper script's defaults are *not* evidence of
   compliance — see rule 3 below.
2. **Reachability proven from this environment.** Send one polite request to
   each primary target host first and log the result. Sandbox/proxy egress
   can silently break tooling: in the Acronis hunt (2026-12-10) subfinder
   returned 0 subdomains in ~12 ms because the egress proxy blocked its
   passive sources (XEIRAN incident #4) — a zero result in milliseconds is
   an *environment* failure, not an empty attack surface. A pipeline that
   "ran clean" against unreachable hosts proves nothing.
3. **Rate-cap audit of every tool before it runs.** Compare each tool's
   hardcoded rate/concurrency against the program cap. hunt.sh's httpx
   stage defaults to 30 rps; Acronis caps at 5 rps/host summed across all
   tools — running the wrapper unmodified would have breached the program
   (XEIRAN incident #5). If a stage cannot be throttled to the cap, run the
   equivalent step manually with compliant flags and log the gap as an
   incident. Program cap > script defaults, always.
4. **Prerequisite inventory.** Most critical classes need an authenticated
   test account — often two tenants, or an admin + low-privilege pair. If
   the account cannot be provisioned from the current environment (e.g. it
   requires the program's credential flow inside the researcher's own
   platform login), record the hypothesis as **WAITING on account
   provisioning** and work the unauthenticated surface instead. Never
   fabricate access, never borrow real credentials, never treat "untested"
   as "tested, no issue".

## 1. The critical classes — and what makes each one Critical

Severity comes from the *demonstrated* impact, not the class name. The same
bug class is Critical in one context and Low in another.

| Class | Critical when (demonstrated) | Merely High/Medium when |
|---|---|---|
| Cross-tenant IDOR/BOLA | One tenant reads/writes another tenant's objects (backups, files, users) using only its own valid token | Only the researcher's own second test tenant is affected in a read-only, non-sensitive way |
| Privilege escalation | Low-privilege role performs admin/partner-level operations (provisioning, billing, user management) | Escalation stays inside one tenant with no sensitive operation reached |
| API authorization / tenant confusion | A token issued for tenant/DC A is accepted by tenant/DC B's gateway; host/tenant hints override token binding | Confusion requires an already-privileged position |
| SSRF | Server fetches cloud metadata (169.254.169.254) or internal services and the response (or a state change) is observable | Only a blind callback to the researcher's own server is proven — that is a lead, not a finding |
| Auth bypass / session flaws | Full account takeover of an arbitrary account (reset-token flaws, session not invalidated after password change, fixation) | Flaw needs the victim's active cooperation or only affects the researcher's own account by design |
| RCE-adjacent chains | File upload / parser / archive-extraction chain reaches code execution or arbitrary file write outside the upload area (prove with the program's prescribed harmless commands only) | Upload is stored but never processed or served executably |
| Stored XSS | Payload executes in an admin's or *another tenant's* console (cross-tenant or privilege-boundary crossing) | Self-XSS, or execution only in the attacker's own view |

Anything not in this table (default pages, banners, version disclosure,
missing headers, public OIDC/JWKS documents) is **not** a critical candidate.
Log it as a lead or a negative and move on; do not inflate it.

## 2. Impact-first triage

Before spending requests on a hypothesis, answer in the hunt log:

1. **Blast radius if true:** one object? one tenant? all tenants? the
   platform operator?
2. **Data/action class:** read, write, delete, provision, bill, execute?
3. **Boundary crossed:** none (own data), role boundary, tenant boundary,
   trust boundary (server → internal network)?
4. **Prerequisites:** unauthenticated? one free account? two tenants? a
   specific product feature enabled?

Work hypotheses in order of (boundary crossed × blast radius) ÷
prerequisites. Cross-tenant BOLA and tenant confusion usually outrank
everything else on multi-tenant SaaS; SSRF outranks them only where a
URL-fetching feature is already identified.

## 3. Hypothesis construction

Every hypothesis is written **before** testing, in this shape (the Acronis
RESEARCH-PLAN.md H-A1…H-A8 entries are the worked example):

- **Rationale** — the architecture fact that makes the flaw plausible.
- **Prerequisites** — accounts/objects needed, all self-provisioned.
- **Permitted?** — the policy line that allows the test, or the gate that
  blocks it.
- **Minimal method** — the smallest request set that distinguishes true
  from false (usually: control request with own object → one replay across
  the boundary → compare).
- **Expected vs. actual** — expected secure behaviour written in advance;
  actual filled in from evidence, never from memory.

A hypothesis with no policy basis or no provisionable prerequisite is
parked, not improvised around.

## 4. Minimal-PoC discipline

- **Own objects only.** Create the target object in tenant A, attack it
  from tenant B. Plant `ZZTEST…` canary markers in anything you create.
- **One boundary-crossing request is the proof.** If it succeeds, stop —
  do not enumerate, do not fetch a second record, do not test write if
  read already proved the point (unless severity genuinely turns on it
  and the policy allows).
- **Reproduce twice** before calling anything a candidate. Record both
  request/response pairs (sanitised, §6).
- **SSRF:** prove with a callback to infrastructure you control first.
  Touch metadata/internal addresses only if the program's rules allow it
  and only to the depth needed to show reachability — one response, then
  stop. Never pivot.
- **RCE:** only the program's prescribed proof commands (e.g. `id`,
  `cat /etc/hosts`); no shells, no persistence, no post-exploitation.
- **Stop conditions (immediate):** a response exposes a real third party's
  data; an action affects anything outside your own test objects; the
  service degrades. Record only the fact and the sanitised shape of what
  was seen — never the data itself.

## 5. Chaining rules

- Chain only findings you have **each** validated independently first.
- A chain's severity is the severity of its demonstrated end impact, not
  the sum of its links' severities.
- Every link must stay inside the program's rules; a chain that needs an
  out-of-policy step (credential attacks, social engineering, another
  program's asset) is not a chain, it is two separate notes.
- Same root cause across endpoints or across chain links = **one report**.

## 6. Evidence and sanitisation

- Evidence lives under the program's `evidence/` folder: raw
  request/response pairs for reproductions 1 and 2, timestamps, the exact
  accounts/objects used (your own test IDs are fine to keep).
- Sanitise before anything leaves the folder: remove session tokens,
  cookies, API keys, and any third-party identifiers that are not the
  point of the proof. If a third party's data appeared, the evidence
  records *that it appeared and its shape* (field names, counts), never
  the values.
- Public-by-design artefacts (OIDC discovery documents, JWKS, login page
  HTML) may be stored whole — they are configuration the operator
  publishes intentionally, and their presence is not a finding.

## 7. Duplicate pressure and severity honesty

- Popular programs accumulate duplicates fast: check the program's
  disclosed reports and known-issues notes before investing in a
  hypothesis, and prefer the less-trodden asset classes (secondary
  product lines, per-DC gateways, staging/beta surfaces the program
  itself points you at).
- A vulnerability already fixed in a beta version may count as a
  duplicate (Acronis states this explicitly) — test the version the
  program says counts.
- **Claim severity from demonstrated impact only.** "Could allow an
  attacker to…" is a theory; the report states what the PoC actually did.
  If the PoC shows cross-tenant *read of a non-sensitive object*, the
  honest severity is not Critical, whatever the class table says the
  ceiling is.
- Expected-value honesty applies too: a program with no published bounty
  table pays what its platform statistics say it pays (Acronis: H1 average
  $200–$250), not what a secondhand table claims. Price the hunt
  accordingly before spending days on it.

## 8. XEIRAN integration

- Hypotheses, outcomes (including negatives and WAITING items), and
  incidents go into the XEIRAN task/incident DB in the same turn they are
  learned (`xeiran.py task transition …`, `xeiran.py incident add …`).
  A negative result with a recorded reason is a deliverable: it stops the
  next session re-walking the same dead end.
- The hunt log (per program, dated) records: reachability verdict, what
  actually ran (commands/stages), per-hypothesis status
  (tested/no-issue · blocked-prerequisite · candidate · confirmed), and
  evidence paths. Nothing is summarised from memory later.
- **The assistant drafts; the user submits personally.** No exceptions
  (see `bug-bounty-hunting` §5). Drafts are written only for *confirmed*
  findings — candidates get evidence and notes, not a report draft.

## Standing reminders

- A scanner hit is a lead; a lead is not a candidate; a candidate is not a
  finding; a finding is not Critical until its impact is demonstrated.
- The critical path on SaaS targets is almost never the scanner — it is
  two test accounts, a documented API, and one replayed request.
- When the environment blocks the work (reachability, provisioning),
  record the block precisely and stop. A well-documented WAITING item is
  worth more than a fabricated "tested".
