#!/usr/bin/env bash
# =============================================================================
# hunt.sh — consolidated, scope-gated bug-bounty recon pipeline (XEIRAN)
#
# PIPELINE (modular): subfinder (passive) -> httpx (live hosts) -> katana
# (crawl, scope-filtered) -> nuclei (conservative severities/tags only).
# Stages can be selected with --tools; only the listed stages run, always in
# the canonical order above. Each stage feeds the next: a stage's input is
# the previous completed stage's output file (or the scope file itself when
# it is the first stage selected).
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
#           [--tools subfinder,httpx,katana,nuclei]
#           [--task-id <xeiran-task-id>] [--program <program-name>]
#   - <scope-file>: one in-scope domain per line (from the program's
#     official scope — nothing else may be added).
#   - --program-rules-checked: operator confirms the program page was read
#     this session (scope, out-of-scope, automation policy, rate limits,
#     required identifier header).
#   - --tools: comma list selecting which pipeline stages run
#     (valid: subfinder, httpx, katana, nuclei; default: all four).
#   - --task-id / --program: recorded in the run metadata (run.json) so
#     every run is tied to its XEIRAN task and program.
#   - Default mode is --dry-run: prints the exact commands, runs nothing,
#     creates nothing on disk. A real run requires the explicit --execute
#     flag. Real runs write runs/<ts>/run.json (structured metadata incl.
#     tool versions) and runs/<ts>/checkpoint.json (stages completed so
#     far — an interrupted run's state stays visible).
#   - Every stage runs under a per-tool timeout wrapper.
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
TOOLS_CSV="subfinder,httpx,katana,nuclei"
TASK_ID=""
PROGRAM=""

usage() {
  echo "Usage: $0 <scope-file> --program-rules-checked [--execute] [--tools a,b,c] [--task-id N] [--program NAME]" >&2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --program-rules-checked) RULES_CHECKED=1; shift ;;
    --execute) EXECUTE=1; shift ;;
    --dry-run) EXECUTE=0; shift ;;
    --tools)
      [ $# -ge 2 ] || { echo "ERROR: --tools needs a value" >&2; usage; exit 2; }
      TOOLS_CSV="$2"; shift 2 ;;
    --task-id)
      [ $# -ge 2 ] || { echo "ERROR: --task-id needs a value" >&2; usage; exit 2; }
      TASK_ID="$2"; shift 2 ;;
    --program)
      [ $# -ge 2 ] || { echo "ERROR: --program needs a value" >&2; usage; exit 2; }
      PROGRAM="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "ERROR: unknown flag: $1" >&2; usage; exit 2 ;;
    *)
      if [ -z "$SCOPE_FILE" ]; then SCOPE_FILE="$1";
      else echo "ERROR: unexpected extra argument: $1" >&2; usage; exit 2; fi
      shift ;;
  esac
done

# --- Tool selection: validate names, keep canonical pipeline order ------------
ALL_TOOLS=(subfinder httpx katana nuclei)
declare -A WANT=()
IFS=',' read -ra REQ_TOOLS <<< "$TOOLS_CSV"
for t in "${REQ_TOOLS[@]}"; do
  t="$(echo "$t" | tr -d '[:space:]')"
  [ -n "$t" ] || continue
  ok=0
  for a in "${ALL_TOOLS[@]}"; do [ "$t" = "$a" ] && ok=1; done
  if [ "$ok" -ne 1 ]; then
    echo "ERROR: unknown tool in --tools: '$t' (valid: ${ALL_TOOLS[*]})" >&2
    exit 2
  fi
  WANT["$t"]=1
done
SELECTED=()
for a in "${ALL_TOOLS[@]}"; do
  [ "${WANT[$a]:-0}" = "1" ] && SELECTED+=("$a")
done
if [ "${#SELECTED[@]}" -eq 0 ]; then
  echo "ERROR: --tools selected no tools" >&2; exit 2
fi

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

# --- Tool availability precheck (selected tools only) --------------------------
for t in "${SELECTED[@]}"; do
  if [ ! -x "$BIN_DIR/$t" ]; then
    echo "REFUSED: selected tool missing or not executable: $BIN_DIR/$t" >&2
    echo "Install it from its official release (see tools/INSTALL-LOG.md) or" >&2
    echo "drop it from --tools. Nothing was run." >&2
    exit 3
  fi
done

TS=$(date +%Y%m%d-%H%M%S)
RUN_DIR="$RUNS_DIR/$TS"

stage_output() {
  case "$1" in
    subfinder) echo "$RUN_DIR/01-subdomains.txt" ;;
    httpx)     echo "$RUN_DIR/02-live-hosts.txt" ;;
    katana)    echo "$RUN_DIR/03-crawled-urls.txt" ;;
    nuclei)    echo "$RUN_DIR/04-nuclei-leads.txt" ;;
  esac
}

# build_cmd <tool> <input-file> — sets CMD (array) and STAGE_TIMEOUT (seconds).
# Commands are rate-limited and conservative, as before.
declare -a CMD
STAGE_TIMEOUT=0
build_cmd() {
  local tool="$1" in="$2" out="$3"
  case "$tool" in
    # subfinder: passive only, 10 threads.
    subfinder)
      CMD=("$BIN_DIR/subfinder" -dL "$in" -t 10 -timeout 30 -silent -o "$out")
      STAGE_TIMEOUT=900 ;;
    # httpx: 10 threads, max 30 req/s, 10s timeout.
    httpx)
      CMD=("$BIN_DIR/httpx" -l "$in" -threads 10 -rate-limit 30 -timeout 10 -status-code -silent -o "$out")
      STAGE_TIMEOUT=1800 ;;
    # katana: crawl depth 2, concurrency 5, field-scope restricted to the
    # registered domain of each target (scope filter), 10s timeout.
    katana)
      CMD=("$BIN_DIR/katana" -list "$in" -d 2 -c 5 -fs rdn -timeout 10 -silent -o "$out")
      STAGE_TIMEOUT=1800 ;;
    # nuclei: conservative — medium+ severities only, intrusive/dos/fuzz/
    # bruteforce templates excluded, 10 req/s, concurrency 5.
    nuclei)
      CMD=("$BIN_DIR/nuclei" -l "$in" -severity medium,high,critical -exclude-tags dos,intrusive,fuzz,bruteforce -rate-limit 10 -concurrency 5 -timeout 10 -silent -o "$out")
      STAGE_TIMEOUT=3600 ;;
  esac
  if [ -n "${HUNT_USER_AGENT:-}" ]; then
    case "$tool" in
      httpx|katana|nuclei) CMD+=(-H "User-Agent: $HUNT_USER_AGENT") ;;
    esac
  fi
}

tool_version() {
  # first line of the tool's version output, ANSI codes stripped
  timeout 20 "$BIN_DIR/$1" -version 2>&1 | head -1 | sed -e 's/\x1b\[[0-9;]*m//g' || true
}

print_cmd() { printf '%q ' "$@"; echo; }

# --- Plan: walk the selected stages, threading each stage's output onward -----
declare -a PLAN_LABELS=()
declare -a PLAN_CMDS=()
FEED="$SCOPE_FILE"
i=0
for t in "${SELECTED[@]}"; do
  i=$((i + 1))
  OUT="$(stage_output "$t")"
  build_cmd "$t" "$FEED" "$OUT"
  PLAN_LABELS+=("$t")
  PLAN_CMDS+=("$(print_cmd timeout "$STAGE_TIMEOUT" "${CMD[@]}")")
  FEED="$OUT"
done

if [ "$EXECUTE" -ne 1 ]; then
  echo "DRY-RUN (default): nothing will be executed."
  echo "Scope file : $SCOPE_FILE ($DOMAIN_COUNT domain(s))"
  echo "Run dir    : $RUN_DIR"
  echo "Tools      : ${SELECTED[*]}"
  echo
  echo "Would run, in order:"
  for j in "${!PLAN_CMDS[@]}"; do
    echo "  $((j + 1))) ${PLAN_CMDS[$j]}"
  done
  echo
  echo "Re-run with --execute to run for real. Scanner output = LEADS, not findings."
  exit 0
fi

# --- Execute -------------------------------------------------------------------
mkdir -p "$RUN_DIR"
cp "$SCOPE_FILE" "$RUN_DIR/00-scope.txt"

# Structured run metadata (run.json): task/program/scope/timestamp/versions.
VERSIONS_JSON=""
for t in "${SELECTED[@]}"; do
  v="$(tool_version "$t")"
  v="${v//\\/\\\\}"; v="${v//\"/\\\"}"
  VERSIONS_JSON="${VERSIONS_JSON:+$VERSIONS_JSON, }\"$t\": \"$v\""
done
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "$RUN_DIR/run.json" <<EOF
{
  "execution_id": "$TS",
  "started_at": "$STARTED_AT",
  "task_id": "${TASK_ID:-null}",
  "program": "${PROGRAM:-}",
  "scope_file": "$SCOPE_FILE",
  "scope_domains": $DOMAIN_COUNT,
  "tools_selected": [$(printf '"%s", ' "${SELECTED[@]}" | sed 's/, $//')],
  "tool_versions": { $VERSIONS_JSON },
  "user_agent_env_set": $([ -n "${HUNT_USER_AGENT:-}" ] && echo true || echo false)
}
EOF

write_checkpoint() {
  # write_checkpoint "<completed csv>" "<failed csv>" "<last stage>"
  local done_csv="$1" fail_csv="$2" last="$3"
  local done_json="" fail_json="" item
  if [ -n "$done_csv" ]; then
    done_json="$(printf '%s' "$done_csv" | sed 's/[^,]*/"&"/g; s/,/, /g')"
  fi
  if [ -n "$fail_csv" ]; then
    fail_json="$(printf '%s' "$fail_csv" | sed 's/[^,]*/"&"/g; s/,/, /g')"
  fi
  cat > "$RUN_DIR/checkpoint.json" <<EOF
{
  "execution_id": "$TS",
  "updated_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "completed_stages": [ $done_json ],
  "failed_stages": [ $fail_json ],
  "last_stage": "$last"
}
EOF
}
write_checkpoint "" "" ""

echo "Run dir: $RUN_DIR"
FEED="$SCOPE_FILE"
DONE_CSV=""
FAIL_CSV=""
TOTAL="${#SELECTED[@]}"
i=0
for t in "${SELECTED[@]}"; do
  i=$((i + 1))
  OUT="$(stage_output "$t")"
  build_cmd "$t" "$FEED" "$OUT"
  echo "[$i/$TOTAL] $t (timeout ${STAGE_TIMEOUT}s)..."
  if timeout "$STAGE_TIMEOUT" "${CMD[@]}"; then
    DONE_CSV="${DONE_CSV:+$DONE_CSV,}$t"
    [ -f "$OUT" ] && FEED="$OUT"
  else
    rc=$?
    echo "  stage $t exited rc=$rc — recorded in checkpoint, continuing." >&2
    FAIL_CSV="${FAIL_CSV:+$FAIL_CSV,}$t"
  fi
  write_checkpoint "$DONE_CSV" "$FAIL_CSV" "$t"
done
echo "Done. Outputs in $RUN_DIR — verify each lead manually before it counts as a finding."
