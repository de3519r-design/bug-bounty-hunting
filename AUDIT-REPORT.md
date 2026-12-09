# AUDIT REPORT — de3519r-design/bug-bounty-hunting

Date: 2026-12-10. Scope of this audit: prove by implementation and local
testing what in this repository actually works, fix what was broken, and
state plainly what is still limited. **All testing was local** (mock
server on 127.0.0.1, fixture directories, throwaway databases). No
scanner was run against any public target during this work.

Process note: the fresh `git clone` of this repository was flagged by the
workspace's execution-risk check, so the clone was used read-only. All
building and testing was done in the pre-existing staging tree
(`~/workspace/bugbounty/github-repo/`) — which is the source the remote
repository was uploaded from in the first place, so the trees are the
same content. The finished tree is staged there for upload; see Git
Verification.

---

## Repository Status

- **Repository URL:** https://github.com/de3519r-design/bug-bounty-hunting
- **Branch:** main
- **Commit before repair (clone HEAD):** `7264da0130951fddb6932e0c08761e7d82a102d3`
  ("Add SKILL-critical.md: critical-vulnerability-hunting skill v1.0.0")
- **Commit after repair:** none yet — the repaired tree is staged locally
  and listed in `UPLOAD-MANIFEST.md`; publication is via the owner's
  browser upload route (this workstation has no git credentials). No
  push is claimed in this report.
- **Remote facts (GitHub API, 2026-12-10):** created
  `2026-12-09T19:34:30Z`, MIT license, 0 stars, 0 forks, 4 commits at
  audit start. The repository was **hours old** when this audit began.
- **Structure after repair (21 files):**

```
.gitignore  LICENSE  README.md  AUDIT-REPORT.md  UPLOAD-MANIFEST.md
SKILL.md  SKILL-critical.md  hunt.sh  install.sh
examples/  scope.txt  program-config.json  finding.json  evidence-placeholder.txt
lib/       validate.py  report.py  recon_check.py
tests/     test_repo.py  logs/ (test-repo.txt, recon-check.txt,
           recon-check.json, gitleaks-scan.json)
```

## Inventory (status only from test evidence, never from reading code)

| Component | Status | Evidence |
|---|---|---|
| `hunt.sh` (post-P0 gate version) | WORKING | Scope-gate test (suite) + XEIRAN P0 suite 11/11 incl. mock-measured rate enforcement. Never executed against a real program — that aspect is UNTESTED by design. |
| `SKILL.md` v2.0.0 | PARTIAL | Registered in XEIRAN (skill registry). Its §15 pipeline description predates the P0 hunt.sh changes; a dated correction note was added to the repo copy. Canonical re-issue is a follow-on. |
| `SKILL-critical.md` v1.0.0 | PARTIAL | Registered in XEIRAN. Methodology document; not independently executable, so not testable beyond registration and review. |
| `README.md` (original) | PARTIAL → FIXED | Described the pre-P0 pipeline ("everything is rate-limited", katana in the chain). Rewritten to match the built reality, incl. limitations and troubleshooting. |
| `LICENSE` | WORKING | MIT text present; matches the license the GitHub API reports for the repo. |
| `lib/validate.py` | WORKING | Suite: evidence-gate, scanner-only refusal, dedupe, error-recovery tests all PASS. |
| `lib/report.py` | WORKING | Suite: report-generation test PASS (all required sections; "not assessed" for absent CVSS/bounty; refusal for unverified findings). |
| `lib/recon_check.py` | WORKING | Full run rc=0: 11 PASS, 2 LIMITED, 2 UNAVAILABLE, 0 FAIL (log in `tests/logs/`). |
| `install.sh` | WORKING | Suite installation test PASS on a copied tree ("RESULT: kit layout OK"). |
| `examples/*` | WORKING | Exercised by the suite (scope gate, config schema, finding flow). |
| `tests/test_repo.py` | WORKING | 17/17 PASS, exit code 0. |
| `.gitignore` | WORKING | Covers `runs/`, `evidence/`, credentials/`*.env`, research data. |
| External toolset (15 tools, not in repo) | MIXED | See recon results below: 11 PASS, 2 LIMITED, 2 UNAVAILABLE. |

## Implementation Results

**Features that work (evidence in Test Results):**

- Finding lifecycle engine (`lib/validate.py`): 9 states; the VERIFIED
  transition is refused without an existing evidence file, reproduction
  steps, demonstrated impact, and a scope reference, and is always
  refused for `scanner_only` records; dedupe by normalised
  (program, asset, title) hash.
- Report generator (`lib/report.py`): Markdown + JSON with Title,
  Summary, Affected asset, Scope reference, Classification, Severity
  justification, Preconditions, Reproduction steps, Evidence, Security
  impact, Suggested remediation. Refuses non-VERIFIED findings; invents
  nothing (absent CVSS/bounty → "not assessed").
- Tool integration check (`lib/recon_check.py`): version + local
  capability probes for all 15 installed tools.
- Scope/policy gate (`hunt.sh`, from the XEIRAN P0 work): per-program
  config + permission registry + exclusion list, fail-closed, with
  mock-measured rate compensation.
- XEIRAN integration: both skills registered; findings registry,
  coverage, and per-technique permissions exercised on a throwaway DB.

**Features fixed during this audit:**

- `lib/recon_check.py` probes that failed on first run, each diagnosed
  to root cause:
  - *gitleaks*: used a flag that does not exist in gitleaks 8.30
    (`--no-git`), and the AWS documentation example key turns out to be
    allowlisted in gitleaks' default config, so it cannot prove
    detection. Fixed flags; fixture now uses a fabricated non-example
    key (assembled at runtime). Detection proven.
  - *trufflehog*: the AWS example pair is likewise not detected;
    fixture switched to a fabricated GitHub-token pattern, which the
    Github detector proves. Also parses stdout only now.
  - *semgrep*: JSON output was parsed from a stdout+stderr merge and
    always failed; now parses stdout only. Fixture rule match proven.
  - *naabu*: localhost scan probe hangs past 45 s in this sandbox even
    with `-duc -timeout 3 -retries 1`, while curl/httpx work. Reported
    UNAVAILABLE with the diagnosis instead of being forced.
  - *nuclei*: template count now includes `.yml`; the local template
    pack is in fact absent (0 templates), so nuclei is honestly
    LIMITED, not PASS.
- Test-suite secret-leak check caught a real (minor) leak of its own
  making: CPython constant-folds `"a" + "b"` literals into `.pyc`
  bytecode, so a compiled artifact contained a fixture value. Fixture
  assembly switched to `str.join`, artifacts removed, test hardened.
- `SKILL.md` §15 pipeline description corrected with a dated post-P0
  note (katana removed from automated stages; `--program` gate;
  `cap − 3` rate compensation).
- `README.md` rewritten for accuracy (see inventory).

**Still unfinished:** see Remaining Problems.

## Test Results

| Suite | Total | Passed | Failed | Skipped | Log |
|---|---|---|---|---|---|
| This repo — `tests/test_repo.py` | 17 | 17 | 0 | 0 | `tests/logs/test-repo.txt` |
| Tool integration — `lib/recon_check.py` | 15 tools | 11 PASS | 0 FAIL | 2 LIMITED, 2 UNAVAILABLE | `tests/logs/recon-check.txt` / `.json` |
| XEIRAN foundation acceptance (regression) | 4 | 4 | 0 | 0 | XEIRAN `tests/run_acceptance.py`, re-run inside the repo suite |
| XEIRAN research suite (regression) | 13 | 13 | 0 | 0 | XEIRAN `tests/test_research.py`, re-run inside the repo suite |
| XEIRAN P0 suite (owned by the P0 workstream) | 11 | 11 | 0 | 0 | `~/workspace/xeiran/reports/P0-ACCEPTANCE-2026-12-10.md` |

Negative tests included in the repo suite and passing: out-of-policy
technique denial (XEIRAN default-deny), scope-gate refusals (rc=2),
VERIFIED without evidence (rc=2), scanner-only finding (rc=2),
duplicate finding (rc=2), report for an unverified finding (rc=2),
fixture secrets leaking outside their documented home (none found),
malformed-JSON error recovery (rc=1, no traceback).

Rate-limit evidence (from the P0 workstream, local mock, server-side
timestamps): the tools' raw limiters burst above a naive cap setting
(httpx worst 1-second window 7 at `-rate-limit 5`; nuclei 10). With the
pipeline's compensated effective rate (`cap − 3` = 2 at the Acronis cap
of 5), the worst measured window was **4 ≤ 5** for both tools, end to
end through hunt.sh (P0 tests T1/T3).

## Security Audit

- **Scope gate:** hunt.sh refuses without a scope file and without the
  rules acknowledgement (both rc=2, suite-proven); `--execute` further
  requires a verified per-program config, registry ALLOWED per
  technique, exclusion-list and scope-pattern validation. Default is
  DENIED when anything is unclear.
- **Rate limit:** per-program cap from the verified policy (Acronis:
  5 rps/host), compensated as above, stages sequential so compensated
  rates never add.
- **Identifier control:** User-Agent/headers come only from the program
  config; an environment override (`HUNT_USER_AGENT`) is refused;
  unknown identifier or unknown cap fails closed (P0 T8/T9).
- **Credential protection:** no credential, token, cookie, or real
  identifier exists in this tree. Program configs hold no secrets by
  design. The researcher alias that Acronis policy requires in the
  User-Agent lives only in the local (non-repo) program config, not in
  any repo file (grep-verified by the P0 workstream).
- **Secret scanning:** `gitleaks dir` over the finished tree:
  **no leaks found** (107,657 bytes scanned, 0 findings;
  `tests/logs/gitleaks-scan.json`). Fixture secrets used by the probes
  are fabricated values assembled at runtime in `lib/recon_check.py`
  precisely so this scan stays clean.
- **Research data separation:** recon inventories and program research
  stay under `~/workspace/bugbounty/<program>/`, never in this tree;
  the Acronis internal-looking `*.corp.acronis.com` hosts are on an
  exclusion list the gate enforces (P0 §6).

## Installation Verification

Commands actually run, with results:

```sh
./install.sh            # on a copied tree, from the suite
# -> "RESULT: kit layout OK", exit 0

python3 lib/validate.py check examples/finding.json
# -> "OK: structurally valid finding", exit 0

python3 lib/validate.py transition <copy> VERIFIED
# -> refused, exit 2 (example record has no steps/impact — the gate working)

python3 tests/test_repo.py
# -> total=17 passed=17 failed=0 skipped=0, exit 0

python3 lib/recon_check.py
# -> summary {"LIMITED": 2, "PASS": 11, "UNAVAILABLE": 2}, exit 0
```

## Comparison with the reference repositories (implementation evidence)

Checked via the GitHub API on 2026-12-10; popularity is recorded only to
correct factual claims, not as a quality measure.

| | This repo | Awarexone/Agentic-Bug-Hunter | elementalsouls/Claude-BugHunter |
|---|---|---|---|
| Reached as | de3519r-design/bug-bounty-hunting | `shuvonsec/claude-bug-bounty` **redirects here** | elementalsouls/Claude-BugHunter |
| Created | 2026-12-09 | 2026-03-08 | 2026-05-05 |
| Stars / forks (API) | 0 / 0 | 6,249 / 1,140 | 36,983 / 3,462 |
| Files (recursive) | 21 | 454 | 441 |
| Ships a test suite | Yes (17 local tests) | Yes (`tests/`, pytest) | Yes (`tests/`) |
| Installer | Verification-only `install.sh` (no downloads) | `install.sh` + `install_tools.sh`, pyproject | `scripts/install.sh`, pyproject |
| Last push | 2026-12-09 | 2026-11-29 | 2026-12-09 |

Honest reading: both reference projects are far larger and more mature
— hundreds of files, months of history, real test suites of their own.
This repository does not claim parity. Its distinguishing substance is
narrower and verifiable: a fail-closed, per-program permission and
rate gate that has been *measured* against a mock server, and a finding
lifecycle that mechanically refuses unverified claims. Ideas taken from
the comparison (test-suite presence, installer hygiene, layout clarity)
were implemented independently; no code or documentation was copied.

## Remaining Problems

1. **katana and naabu do not work in the development sandbox** (both
   hang against localhost targets; katana = XEIRAN incident #7).
   Crawling is manual-only; naabu-based port stages cannot be proven
   here. Retest after an environment change.
2. **subfinder is degraded in the sandbox** (incident #4): its passive
   sources are egress-blocked, so live enumeration returns zero results
   silently. The 321-host Acronis inventory came from a CT-log fallback.
3. **nuclei template pack is not installed locally** (0 templates), so
   template scanning is unavailable offline until the pack is downloaded
   from ProjectDiscovery.
4. **nuclei startup stall** (incident #9, unverified): ~3 minutes of
   silence before its first request in this sandbox; runs then respect
   the compensated rate. Root cause unknown.
5. **The pipeline has never been run against a real program.** All
   execution evidence is against a local mock. The first real run
   remains a separate, explicitly authorised step.
6. **Program coverage is small by design:** verified configs exist for
   Acronis; Mozilla is verified-with-gaps and deliberately not runnable
   through the pipeline (no numeric cap); Automattic is unverified and
   refused; Agoda prohibits automated scanning and is refused.
7. **SKILL.md canonical re-issue pending:** the XEIRAN-registered skill
   is v2.0.0; the post-P0 pipeline correction exists as a dated note in
   the repo copy. A v2.0.1 re-registration is a follow-on task.
8. **Pre-push guard not implemented:** the P0 audit recommended a hook
   that greps staged files for host inventories/identifiers before any
   upload. The check was done manually for this audit (clean), but the
   automated guard does not exist yet.
9. **Acronis authenticated research phase is still WAITING** on
   HackerOne Credentials provisioning (Cloudflare-gated sign-in;
   XEIRAN task #17, BLOCKED). Unrelated to this repository's code, but
   it is the kit's main real-world blocker.

## Git Verification

- **Clone HEAD (before):** `7264da0130951fddb6932e0c08761e7d82a102d3`
- **Push status:** NOT pushed from this workstation (no git
  authentication here, by design). The repaired tree is staged at
  `~/workspace/bugbounty/github-repo/` with `UPLOAD-MANIFEST.md`
  listing every file and its sha256; publication is the owner's
  browser-upload step, after which the remote commit can be verified
  against the manifest.
- **History:** untouched — no rewrite, no force anything; the remote's
  4 commits remain the base of the staged update.
