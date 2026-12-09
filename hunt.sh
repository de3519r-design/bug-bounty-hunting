#!/usr/bin/env bash
# =============================================================================
# hunt.sh — consolidated, scope-gated bug-bounty recon pipeline (XEIRAN)
#
# PIPELINE (modular): subfinder (passive) -> httpx (live hosts) -> nuclei
# (conservative severities/tags only). Stages can be selected with --tools;
# only the listed stages run, always in the canonical order above. Each
# stage feeds the next: a stage's input is the previous completed stage's
# output, cleaned to its first field per line (httpx appends " [status]" to
# its output lines; downstream tools must receive bare URLs/hosts).
#
# KATANA IS REMOVED from the automated stages. katana v1.9.0 does have rate
# flags (-rl / -hrl), but the binary HANGS in this environment and sends
# zero requests — reproduced 2026-12-10 against a localhost mock server
# (120 s timeout, 0 requests, with and without -duc), on top of the earlier
# production-proxy hangs (XEIRAN incident #7). A stage that cannot execute
# cannot be part of an automated pipeline. Crawling is manual-only until
# katana is retested after an environment change. Asking for katana in
# --tools is refused with this reason.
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
# *** P0 POLICY GATE (fail-closed, no bypass path) ***
# Every EXECUTING run must pass ALL of these gates, in this order, before
# any stage runs:
#   1. --program <id> is given and programs/<id>.json loads and parses.
#   2. The program config's verification_status is not "unverified".
#   3. Every selected tool is in the config's allowed_tools, and every
#      selected stage's technique is in allowed_techniques.
#   4. The XEIRAN permission registry (xeiran.py research permission check)
#      returns ALLOWED for every selected stage's technique. DENIED,
#      RESTRICTED, unknown policy, or a registry error all refuse the run.
#      This is the central policy gate: there is NO code path that runs a
#      requesting stage without gates 1–4 having passed.
#   5. Every scope entry's host matches the config's scope_roots /
#      scope_patterns, and no scope entry appears in the config's
#      excluded_hosts_file.
#   6. If any requesting stage (httpx, nuclei) is selected: the config's
#      rate_limit_rps_per_host is a positive integer and its
#      required_user_agent is non-empty. Null cap or null identifier =
#      fail closed.
#
# *** RATE-LIMIT MODEL (why the cap provably holds) ***
# Stages run STRICTLY SEQUENTIALLY (single loop, no background jobs), so at
# any instant at most one tool is sending requests. The tools' own limiters
# are token buckets whose BURST exceeds the configured rate, measured
# against a local mock server on 2026-12-10 (max requests in any 1-second
# sliding window, cap-relevant rows):
#   httpx : rl=5 -> window 7 | rl=3 -> window 5 | rl=2 -> window 4
#   nuclei: rl=5 -> window 10 | rl=3 -> window 6 | rl=2 -> window 4
# Setting a tool's -rate-limit to the program cap therefore does NOT hold
# the cap at the server. hunt.sh applies a measured burst compensation:
#   effective tool rate = max(1, cap - 3)
# At cap 5 both requesting tools run at rl=2 and the measured worst
# 1-second window is 4 requests — inside the cap with headroom. The
# compensation was measured at cap 5 (the only verified capped program);
# other caps inherit the same -3 margin, and xeiran/tests/test_p0.py
# re-measures the property end-to-end. subfinder sends NO requests to
# target hosts (third-party passive sources only), so it cannot contribute
# to the per-host rate. The full effective config, the cap, and the
# effective tool rate are recorded in run.json for every run.
#
# USAGE:
#   hunt.sh <scope-file> --program <id> --program-rules-checked [--execute]
#           [--tools subfinder,httpx,nuclei] [--task-id <xeiran-task-id>]
#   - <scope-file>: one in-scope domain/URL per line (from the program's
#     official scope — nothing else may be added).
#   - --program: REQUIRED for --execute. Loads bugbounty/programs/<id>.json
#     (override the directory with HUNT_PROGRAMS_DIR). Dry-run without
#     --program prints a legacy plan with NO policy gate applied and is
#     labelled as such; it executes and creates nothing.
#   - --program-rules-checked: operator confirms the program page was read
#     this session (scope, out-of-scope, automation policy, rate limits,
#     required identifier header).
#   - --tools: comma list selecting stages (valid: subfinder, httpx,
#     nuclei; default: all three).
#   - Default mode is --dry-run: prints the exact commands, runs nothing,
#     creates nothing on disk. A real run requires --execute. Real runs
#     write runs/<ts>/run.json (structured metadata incl. the full
#     effective program config and tool versions) and
#     runs/<ts>/checkpoint.json (stages completed so far).
#   - Every stage runs under a per-tool timeout wrapper.
#   - Identifiers come ONLY from the program config. The old HUNT_USER_AGENT
#     env var is refused if set: a shared identifier across programs is
#     exactly the failure this gate exists to prevent.
#
# Optional env: HUNT_PROGRAMS_DIR, HUNT_RUNS_DIR, XEIRAN_CLI, XEIRAN_DB
# (passed through to the XEIRAN CLI for the permission gate).
# =============================================================================
set -euo pipefail

BIN_DIR="$HOME/workspace/bugbounty/tools/bin"
RUNS_DIR="${HUNT_RUNS_DIR:-$HOME/workspace/bugbounty/runs}"
PROGRAMS_DIR="${HUNT_PROGRAMS_DIR:-$HOME/workspace/bugbounty/programs}"
XEIRAN_CLI="${XEIRAN_CLI:-$HOME/workspace/xeiran/core/xeiran.py}"

SCOPE_FILE=""
RULES_CHECKED=0
EXECUTE=0
TOOLS_CSV="subfinder,httpx,nuclei"
TASK_ID=""
PROGRAM=""

usage() {
  echo "Usage: $0 <scope-file> --program <id> --program-rules-checked [--execute] [--tools a,b,c] [--task-id N]" >&2
}

refuse() { echo "REFUSED: $1" >&2; [ -n "${2:-}" ] && echo "$2" >&2; exit "${3:-2}"; }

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

# Identifiers are per-program config only (P0). A shared env identifier is
# refused outright so it can never silently override a program profile.
if [ -n "${HUNT_USER_AGENT:-}" ]; then
  refuse "HUNT_USER_AGENT is set. Identifiers now come only from the per-program config (programs/<id>.json); a shared env identifier is refused by design. Unset it and use --program."
fi

# --- Tool selection: validate names, keep canonical pipeline order ------------
ALL_TOOLS=(subfinder httpx nuclei)
declare -A WANT=()
IFS=',' read -ra REQ_TOOLS <<< "$TOOLS_CSV"
for t in "${REQ_TOOLS[@]}"; do
  t="$(echo "$t" | tr -d '[:space:]')"
  [ -n "$t" ] || continue
  if [ "$t" = "katana" ]; then
    refuse "katana was REMOVED from the automated stages: the installed binary hangs in this environment and sends zero requests (XEIRAN incident #7; reproduced against a localhost mock on 2026-12-10). Crawling is manual-only until katana is retested after an environment change."
  fi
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

# Technique each stage exercises (XEIRAN permission registry vocabulary).
declare -A TECHNIQUE_OF=( [subfinder]="passive research" [httpx]="HTTP requests" [nuclei]="automated vulnerability scanning" )
# Stages that send requests to target hosts.
declare -A REQUESTING=( [httpx]=1 [nuclei]=1 )
HAS_REQUESTING=0
for t in "${SELECTED[@]}"; do [ "${REQUESTING[$t]:-0}" = "1" ] && HAS_REQUESTING=1; done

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

# --- Program gate: required for execution; validated whenever given ----------
CFG_FILE=""
CFG_STATUS=""
CFG_CAP=""
CFG_UA=""
CFG_EXCL_FILE=""
declare -a CFG_HEADERS=()   # "Name: Value" strings from required_headers
declare -a PERM_VERDICTS=() # "technique=VERDICT" audit strings
if [ "$EXECUTE" -eq 1 ] && [ -z "$PROGRAM" ]; then
  refuse "--execute requires --program <id>. There is no execution path without a verified per-program config and the XEIRAN permission gate."
fi
if [ -n "$PROGRAM" ]; then
  command -v jq >/dev/null 2>&1 || refuse "jq is required to parse program configs and was not found. Fail-closed: nothing was run."
  CFG_FILE="$PROGRAMS_DIR/$PROGRAM.json"
  [ -f "$CFG_FILE" ] || refuse "unknown program '$PROGRAM': no config at $CFG_FILE. Create and verify a per-program config first; unknown programs are never run."
  python3 -m json.tool "$CFG_FILE" >/dev/null 2>&1 || refuse "program config $CFG_FILE is not valid JSON. Fail-closed: nothing was run."
  cfg_id="$(jq -r '.program_id // empty' "$CFG_FILE")"
  [ "$cfg_id" = "$PROGRAM" ] || refuse "program config $CFG_FILE has program_id '$cfg_id', which does not match --program '$PROGRAM'. Config mix-ups are refused."
  CFG_STATUS="$(jq -r '.verification_status // empty' "$CFG_FILE")"
  if [ "$CFG_STATUS" = "unverified" ] || [ -z "$CFG_STATUS" ]; then
    refuse "program '$PROGRAM' has verification_status '${CFG_STATUS:-missing}'. Its official policy has not been verified from a captured source; no run (not even a gated one) is permitted."
  fi
  # allowed_tools / allowed_techniques gates
  for t in "${SELECTED[@]}"; do
    if ! jq -e --arg t "$t" '.allowed_tools | index($t)' "$CFG_FILE" >/dev/null; then
      refuse "tool '$t' is not in program '$PROGRAM' allowed_tools ($(jq -c '.allowed_tools' "$CFG_FILE")). The program does not authorise this tool."
    fi
    tech="${TECHNIQUE_OF[$t]}"
    if ! jq -e --arg x "$tech" '.allowed_techniques | index($x)' "$CFG_FILE" >/dev/null; then
      refuse "technique '$tech' (stage $t) is not in program '$PROGRAM' allowed_techniques ($(jq -c '.allowed_techniques' "$CFG_FILE"))."
    fi
    if jq -e --arg x "$tech" '.prohibited_techniques | index($x)' "$CFG_FILE" >/dev/null; then
      refuse "technique '$tech' (stage $t) is PROHIBITED for program '$PROGRAM' by its verified policy."
    fi
  done
  # Central policy gate: XEIRAN permission registry, per technique.
  [ -f "$XEIRAN_CLI" ] || refuse "XEIRAN CLI not found at $XEIRAN_CLI; the central permission gate cannot be consulted. Fail-closed."
  for t in "${SELECTED[@]}"; do
    tech="${TECHNIQUE_OF[$t]}"
    verdict="$(python3 "$XEIRAN_CLI" research permission check --program "$PROGRAM" --technique "$tech" 2>/dev/null | head -1 || true)"
    PERM_VERDICTS+=("$tech=$verdict")
    if [ "$verdict" != "ALLOWED" ]; then
      refuse "XEIRAN permission gate: technique '$tech' for program '$PROGRAM' is '${verdict:-ERROR}' (only ALLOWED passes). Stage '$t' will not run. If the registry is wrong, fix the registry entry from the verified policy document — do not bypass this gate."
    fi
  done
  # Identifier + rate gates for requesting stages
  CFG_UA="$(jq -r '.required_user_agent // empty' "$CFG_FILE")"
  CFG_CAP="$(jq -r '.rate_limit_rps_per_host // empty' "$CFG_FILE")"
  if [ "$HAS_REQUESTING" -eq 1 ]; then
    if [ -z "$CFG_UA" ]; then
      refuse "program '$PROGRAM' config has no required_user_agent, but a requesting stage is selected. A mandatory identifier that is not verified fail-closes the run."
    fi
    if [ -z "$CFG_CAP" ]; then
      refuse "program '$PROGRAM' config has no verified rate_limit_rps_per_host, but a requesting stage is selected. An unknown rate limit fail-closes the run."
    fi
    case "$CFG_CAP" in
      *[!0-9]*|"") refuse "program '$PROGRAM' rate_limit_rps_per_host '$CFG_CAP' is not a positive integer. Fail-closed." ;;
    esac
    [ "$CFG_CAP" -ge 1 ] || refuse "program '$PROGRAM' rate_limit_rps_per_host must be >= 1. Fail-closed."
  fi
  while IFS= read -r hk; do
    [ -n "$hk" ] || continue
    hv="$(jq -r --arg k "$hk" '.required_headers[$k] // empty' "$CFG_FILE")"
    [ -n "$hv" ] || refuse "program '$PROGRAM' required_headers has an empty value for '$hk'. An unverified mandatory header fail-closes the run."
    CFG_HEADERS+=("$hk: $hv")
  done < <(jq -r '.required_headers | keys[]' "$CFG_FILE")
  # Scope validation: exclusions first, then scope patterns/roots.
  CFG_EXCL_FILE="$(jq -r '.excluded_hosts_file // empty' "$CFG_FILE")"
  declare -A EXCLUDED=()
  if [ -n "$CFG_EXCL_FILE" ]; then
    [ -f "$CFG_EXCL_FILE" ] || refuse "program '$PROGRAM' names excluded_hosts_file '$CFG_EXCL_FILE', which does not exist. Fail-closed."
    while IFS= read -r line; do
      line="$(echo "$line" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
      [ -n "$line" ] && EXCLUDED["$line"]=1
    done < <(grep -vE '^\s*(#|$)' "$CFG_EXCL_FILE" || true)
  fi
  mapfile -t PATTERNS < <(jq -r '.scope_patterns[]?' "$CFG_FILE")
  mapfile -t ROOTS < <(jq -r '.scope_roots[]?' "$CFG_FILE")
  while IFS= read -r entry; do
    entry="$(echo "$entry" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -n "$entry" ] || continue
    host="$entry"
    host="${host#*://}"          # strip scheme
    host="${host%%/*}"           # strip path
    host="${host%%\?*}"          # strip query
    host="${host##*@}"           # strip userinfo
    host="${host%%:*}"           # strip port
    host="$(echo "$host" | tr '[:upper:]' '[:lower:]')"
    if [ "${EXCLUDED[$host]:-0}" = "1" ]; then
      refuse "scope entry '$entry' (host '$host') is on program '$PROGRAM' exclusion list ($CFG_EXCL_FILE). Excluded hosts are never tested by this pipeline."
    fi
    if [ "${#PATTERNS[@]}" -gt 0 ] || [ "${#ROOTS[@]}" -gt 0 ]; then
      ok=0
      for r in "${ROOTS[@]}"; do [ "$host" = "$r" ] && ok=1; done
      for p in "${PATTERNS[@]}"; do
        # shellcheck disable=SC2254
        case "$host" in $p) ok=1 ;; esac
      done
      [ "$ok" -eq 1 ] || refuse "scope entry '$entry' (host '$host') matches none of program '$PROGRAM' scope_roots/scope_patterns from its verified official scope. Out-of-scope assets are refused."
    fi
  done < <(grep -vE '^\s*(#|$)' "$SCOPE_FILE" || true)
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
    nuclei)    echo "$RUN_DIR/03-nuclei-leads.txt" ;;
  esac
}

# build_cmd <tool> <input-file> <output-file> — sets CMD (array), STAGE_TIMEOUT.
# All rate flags derive from the program cap (see the rate model in the
# header). Without a program config (legacy dry-run only) conservative
# placeholder caps are shown so the plan stays readable; execution is
# impossible on that path.
declare -a CMD
STAGE_TIMEOUT=0
build_cmd() {
  local tool="$1" in="$2" out="$3"
  local cap="${CFG_CAP:-5}"
  # Measured burst compensation (see header): tool rate = max(1, cap - 3).
  local tool_rl=$(( cap > 3 ? cap - 3 : 1 ))
  case "$tool" in
    # subfinder: passive third-party sources only — sends NO requests to
    # target hosts, so it cannot contribute to the per-host rate.
    subfinder)
      CMD=("$BIN_DIR/subfinder" -dL "$in" -t 10 -timeout 30 -silent -o "$out")
      STAGE_TIMEOUT=900 ;;
    # httpx: GLOBAL limiter at the burst-compensated rate; 10 threads share it.
    httpx)
      CMD=("$BIN_DIR/httpx" -l "$in" -threads 10 -rate-limit "$tool_rl" -timeout 10 -status-code -silent -o "$out")
      STAGE_TIMEOUT=1800 ;;
    # nuclei: GLOBAL limiter at the burst-compensated rate, conservative
    # severities/tags, no OAST callbacks, no update check.
    nuclei)
      CMD=("$BIN_DIR/nuclei" -l "$in" -severity medium,high,critical -exclude-tags dos,intrusive,fuzz,bruteforce -rate-limit "$tool_rl" -bulk-size 5 -concurrency 5 -timeout 10 -duc -ni -silent -o "$out")
      STAGE_TIMEOUT=3600 ;;
  esac
  if [ -n "$CFG_UA" ]; then
    case "$tool" in
      httpx|nuclei) CMD+=(-H "User-Agent: $CFG_UA") ;;
    esac
  fi
  local h
  for h in "${CFG_HEADERS[@]}"; do
    case "$tool" in
      httpx|nuclei) CMD+=(-H "$h") ;;
    esac
  done
}

tool_version() {
  timeout 20 "$BIN_DIR/$1" -version 2>&1 | head -1 | sed -e 's/\x1b\[[0-9;]*m//g' || true
}

print_cmd() { printf '%q ' "$@"; echo; }

# --- Plan: walk the selected stages, threading each stage's output onward -----
declare -a PLAN_LABELS=()
declare -a PLAN_CMDS=()
FEED="$SCOPE_FILE"
for t in "${SELECTED[@]}"; do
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
  if [ -n "$PROGRAM" ]; then
    echo "Program    : $PROGRAM (verification_status: $CFG_STATUS, rate cap: ${CFG_CAP:-none}, identifier: ${CFG_UA:+set})"
    echo "Permissions: ${PERM_VERDICTS[*]}"
  else
    echo "Program    : NONE — legacy plan only. NO policy gate was applied;"
    echo "             --execute is refused without --program."
  fi
  echo
  echo "Would run, in order:"
  for j in "${!PLAN_CMDS[@]}"; do
    echo "  $((j + 1))) ${PLAN_CMDS[$j]}"
  done
  echo
  echo "Re-run with --execute to run for real. Scanner output = LEADS, not findings."
  exit 0
fi

# --- Execute (only reachable with a verified program config + gate pass) ------
EFF_RL=""
if [ -n "$CFG_CAP" ]; then
  if [ "$CFG_CAP" -gt 3 ]; then EFF_RL=$((CFG_CAP - 3)); else EFF_RL=1; fi
fi
mkdir -p "$RUN_DIR"
cp "$SCOPE_FILE" "$RUN_DIR/00-scope.txt"

VERSIONS_JSON=""
for t in "${SELECTED[@]}"; do
  v="$(tool_version "$t")"
  v="${v//\\/\\\\}"; v="${v//\"/\\\"}"
  VERSIONS_JSON="${VERSIONS_JSON:+$VERSIONS_JSON, }\"$t\": \"$v\""
done
PERM_JSON=""
for pv in "${PERM_VERDICTS[@]}"; do
  k="${pv%%=*}"; val="${pv#*=}"
  PERM_JSON="${PERM_JSON:+$PERM_JSON, }\"$k\": \"$val\""
done
CFG_JSON="$(jq -c . "$CFG_FILE")"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "$RUN_DIR/run.json" <<EOF
{
  "execution_id": "$TS",
  "started_at": "$STARTED_AT",
  "task_id": "${TASK_ID:-null}",
  "program": "$PROGRAM",
  "scope_file": "$SCOPE_FILE",
  "scope_domains": $DOMAIN_COUNT,
  "tools_selected": [$(printf '"%s", ' "${SELECTED[@]}" | sed 's/, $//')],
  "tool_versions": { $VERSIONS_JSON },
  "program_config_file": "$CFG_FILE",
  "program_config": $CFG_JSON,
  "rate_cap_rps_per_host": ${CFG_CAP:-null},
  "effective_tool_rate_limit": ${EFF_RL:-null},
  "rate_model": "stages run strictly sequentially; tool limiters are token buckets whose burst exceeds the configured rate (measured 2026-12-10), so tools run at max(1, cap-3) and the measured worst 1-second window at the server stays within the cap",
  "permission_verdicts": { $PERM_JSON }
}
EOF

write_checkpoint() {
  local done_csv="$1" fail_csv="$2" last="$3"
  local done_json="" fail_json=""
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
    if [ -f "$OUT" ]; then
      # Feed the NEXT stage a cleaned list: first field of each line only
      # (httpx appends " [status]"; downstream tools need bare URLs/hosts).
      CLEAN="$RUN_DIR/feed-after-$t.txt"
      awk 'NF {print $1}' "$OUT" > "$CLEAN"
      FEED="$CLEAN"
    fi
  else
    rc=$?
    echo "  stage $t exited rc=$rc — recorded in checkpoint, continuing." >&2
    FAIL_CSV="${FAIL_CSV:+$FAIL_CSV,}$t"
  fi
  write_checkpoint "$DONE_CSV" "$FAIL_CSV" "$t"
done
echo "Done. Outputs in $RUN_DIR — verify each lead manually before it counts as a finding."
