# Workflow: initial-program-assessment

- **Objective.** Read the official policy, record a per-program config, run the readiness checklist (modules/intelligence).
- **Preconditions.** Program config exists and is verified; researcher has read the current official policy.
- **Permission requirements.** Per the program config + XEIRAN registry; default DENIED when unclear. Active steps require a GatePass.
- **Inputs.** Program config, scope file, prior research state.
- **Execution steps.** Follow the module documentation for this workflow's module; log every tool run; store evidence as you go.
- **Expected output.** Updated research DB / registry entries and, where applicable, evidence-store entries with hashes.
- **Failure handling.** Stop the step, record a XEIRAN incident with root cause, and mark the task BLOCKED rather than retrying blindly.
- **Stop conditions.** Out-of-scope asset encountered, third-party data in a response, program rate cap reached, or policy ambiguity.
- **Completion criteria.** Outputs recorded, dedupe checked, state transitions carry reasons, and the summary reflects only verified results.
