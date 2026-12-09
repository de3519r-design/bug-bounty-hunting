#!/usr/bin/env bash
# =============================================================================
# hunt.sh — consolidated, scope-gated bug-bounty recon pipeline (XEIRAN)
#
# PIPELINE: subfinder (passive) -> httpx (live hosts) -> katana (crawl,
# scope-filtered) -> nuclei (conservative severities/tags only).
#
# *** SCANNER OUTPUT IS A LEAD, NOT A FINDING. ***
# Every line these tools print is an unverified candidate. A candidate only
# becomes a finding after it is manually reproduced and its impact verified
# by a human/agent following the bug-bounty-hunting skill. Never report raw
# scanner output to a program.
#
# *** THE AGODA RULE ***
# Some programs PROHIBIT automated scanning (verified example: Agoda's
# HackerOne program — automated testing/scanning is forbidden there; manual,
# slow, browser-based testing with self-provisioned accounts only).
# NEVER run this script against a program that prohibits automated scanning.
# Read the program's official rules FIRST and pass --program-rules-checked
# only when you have actually done so and automation is allowed.
#
# USAGE:
#   hunt.sh <scope-file> --program-rules-checked [--execute]
#   - <scope-file>: one in-scope domain per line (from the program's
#     official scope — nothing else may be added).
#   - --program-rules-checked: operator confirms the program page was read
#     this session (scope, out-of-scope, automation policy, rate limits,
#     required identifier header).
#   - Default mode is --dry-run: prints the exact commands, runs nothing.
#     A real run requires the explicit --execute flag.
#
# Optional env: HUNT_USER_AGENT — if set, passed as the User-Agent header to
# httpx/katana/nuclei (e.g. the program-required identifier such as
# "hackerone-zetysvfq" where the program requires requests to carry it).
# =============================================================================
set -euo pipefail

BIN_DIR="$HOME/workspace/bugbounty/tools/bin"
RUNS_DIR="$HOME/workspace/bugbounty/runs"

SCOPE_FILE=""
RULES_CHECKED=0
EXECUTE=0

usage() {
  echo "Usage: $0 <scope-file> --program-rules-checked [--execute]" >&2
}

for arg in "$@"; do
  case "$arg" in
    --program-rules-checked) RULES_CHECKED=1 ;;
    --execute) EXECUTE=1 ;;
    --dry-run) EXECUTE=0 ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "ERROR: unknown flag: $arg" >&2; usage; exit 2 ;;
    *) 
      if [ -z "$SCOPE_FILE" ]; then SCOPE_FILE="$arg";
      else echo "ERROR: unexpected extra argument: $arg" >&2; usage; exit 2; fi
      ;;
  esac
done

# --- Scope gate: refuse to run without BOTH inputs ---------------------------
if [ -z "$SCOPE_FILE" ]; then
  echo "REFUSED: no scope file given." >&2
  echo "This pipeline only runs against an explicit list of in-scope domains" >&2
  echo "taken from the target program's OFFICIAL scope. Provide one domain" >&2
  echo "per line in a scope file and pass it as the first argument." >&2
  usage; exit 2
fi
if [ ! -f "$SCOPE_FILE" ]; then
  echo "REFUSED: scope file '$SCOPE_FILE' does not exist." >&2; exit 2
fi
# strip blank lines / comments; require at least one domain
DOMAIN_COUNT=$(grep -cvE '^\s*(#|$)' "$SCOPE_FILE" || true)
if [ "$DOMAIN_COUNT" -eq 0 ]; then
  echo "REFUSED: scope file '$SCOPE_FILE' contains no domains." >&2; exit 2
fi
if [ "$RULES_CHECKED" -ne 1 ]; then
  echo "REFUSED: --program-rules-checked not given." >&2
  echo "Before ANY active tool runs you must read the program's official page" >&2
  echo "(HackerOne / Bugcrowd / Intigriti / program site) and confirm: scope," >&2
  echo "out-of-scope assets, AUTOMATION POLICY, rate limits, and any required" >&2
  echo "identifier header. If the program prohibits automated scanning" >&2
  echo "(example: Agoda), DO NOT run this script against it at all." >&2
  usage; exit 2
fi

# --- Tool sanity --------------------------------------------------------------
for t in subfinder httpx katana nuclei; do
  if [ ! -x "$BIN_DIR/$t" ]; then
    echo "ERROR: required tool missing or not executable: $BIN_DIR/$t" >&2; exit 3
  fi
done

TS=$(date +%Y%m%d-%H%M%S)
RUN_DIR="$RUNS_DIR/$TS"
SUBS="$RUN_DIR/01-subdomains.txt"
LIVE="$RUN_DIR/02-live-hosts.txt"
URLS="$RUN_DIR/03-crawled-urls.txt"
FINDINGS="$RUN_DIR/04-nuclei-leads.txt"

UA_ARGS=()
if [ -n "${HUNT_USER_AGENT:-}" ]; then
  UA_ARGS=(-H "User-Agent: $HUNT_USER_AGENT")
fi

# --- Commands (rate-limited, conservative) ------------------------------------
# subfinder: passive only, 10 threads.
CMD1=("$BIN_DIR/subfinder" -dL "$SCOPE_FILE" -t 10 -timeout 30 -silent -o "$SUBS")
# httpx: 10 threads, max 30 req/s, 10s timeout.
CMD2=("$BIN_DIR/httpx" -l "$SUBS" -threads 10 -rate-limit 30 -timeout 10 -status-code -silent -o "$LIVE")
# katana: crawl depth 2, concurrency 5, field-scope restricted to the
# registered domain of each target (scope filter), 10s timeout.
CMD3=("$BIN_DIR/katana" -list "$LIVE" -d 2 -c 5 -fs rdn -timeout 10 -silent -o "$URLS")
# nuclei: conservative — medium+ severities only, intrusive/dos/fuzz/
# bruteforce templates excluded, 10 req/s, concurrency 5.
CMD4=("$BIN_DIR/nuclei" -l "$URLS" -severity medium,high,critical -exclude-tags dos,intrusive,fuzz,bruteforce -rate-limit 10 -concurrency 5 -timeout 10 -silent -o "$FINDINGS")
if [ "${#UA_ARGS[@]}" -gt 0 ]; then
  CMD2+=("${UA_ARGS[@]}")
  CMD3+=(-H "User-Agent: $HUNT_USER_AGENT")
  CMD4+=("${UA_ARGS[@]}")
fi

print_cmd() { printf '%q ' "$@"; echo; }

if [ "$EXECUTE" -ne 1 ]; then
  echo "DRY-RUN (default): nothing will be executed."
  echo "Scope file : $SCOPE_FILE ($DOMAIN_COUNT domain(s))"
  echo "Run dir    : $RUN_DIR"
  echo
  echo "Would run, in order:"
  echo "  1) $(print_cmd "${CMD1[@]}")"
  echo "  2) $(print_cmd "${CMD2[@]}")"
  echo "  3) $(print_cmd "${CMD3[@]}")"
  echo "  4) $(print_cmd "${CMD4[@]}")"
  echo
  echo "Re-run with --execute to run for real. Scanner output = LEADS, not findings."
  exit 0
fi

mkdir -p "$RUN_DIR"
cp "$SCOPE_FILE" "$RUN_DIR/00-scope.txt"
echo "Run dir: $RUN_DIR"
echo "[1/4] subfinder (passive)..." ; "${CMD1[@]}"
echo "[2/4] httpx (live hosts)..."  ; "${CMD2[@]}" || true
echo "[3/4] katana (crawl, scope-filtered)..." ; "${CMD3[@]}" || true
echo "[4/4] nuclei (conservative leads)..."    ; "${CMD4[@]}" || true
echo "Done. Leads in $FINDINGS — verify each manually before it counts as a finding."
