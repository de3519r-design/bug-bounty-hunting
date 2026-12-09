# Architecture

```mermaid
flowchart TD
    A[Researcher / XEIRAN agent] --> B[bbx CLI / hunt.sh / scripts]
    B --> G{Policy gate<br/>core/permissions.py + program config<br/>+ XEIRAN registry}
    G -- DENIED --> X[Refusal, logged]
    G -- GatePass --> M[Modules]
    M --> R[reconnaissance]
    M --> API[api_research]
    M --> AZ[authz]
    M --> BL[business_logic]
    M --> VA[vuln_analysis]
    R --> T[Tool adapters<br/>tools/adapters]
    M --> V[validation]
    V --> E[evidence store<br/>redacted + hashed]
    V --> REP[reporting]
    M --> DB[(Research DB<br/>core/db.py SQLite)]
    E --> DB
    REP --> DB
```

## Components

- **core/** — config manager (validated JSON configs), structured logging
  with redaction, module registry with dynamic loading, orchestrator (task
  queue, unique IDs, timeouts, retry/backoff, checkpoints, concurrency cap,
  exit-code-verified status), scope matcher, policy gate, SQLite research DB.
- **modules/** — reconnaissance, api_research, authz, business_logic,
  vuln_analysis, validation, evidence, reporting, intelligence. Each is a
  package with a MODULE metadata dict (techniques, mode, permission and
  evidence requirements) and its own README.
- **tools/adapters/** — one adapter per external tool; active adapters
  require a GatePass for that exact tool.
- **hunt.sh** — the gated pipeline (subfinder -> httpx -> nuclei) with the
  P0 gate: program config, XEIRAN registry permission per technique, scope
  + exclusion validation, and a measured rate model (token-bucket burst
  compensation, worst 1-second window 4 <= cap 5 on the local mock).
- **integrations/xeiran/bbx.py** — the operator CLI surface.

## Data flow

Recon output lands in the research DB as assets/endpoints. Candidates are
registered as findings in HYPOTHESIS state. Only manual validation with
evidence promotes them (modules/validation + lib/validate.py). Reports are
generated exclusively from VERIFIED-or-later records.

## Security boundaries

Default deny everywhere: unknown program, technique, scope, cap, or
identifier means refusal. Research data (DB, evidence, run outputs) is
git-ignored and never part of this repository.
