# Module: validation

**Purpose.** The anti-scanner-noise engine. Wraps `lib/validate.py` (the
lifecycle gatekeeper that refuses VERIFIED without evidence, reproduction
steps, impact, scope reference, and `scanner_only == false`) and adds the
full 13-state lifecycle, false-positive classification, evidence-consistency
checks, and a capped confidence score.

**Honesty rule.** The confidence score is a triage aid only: capped at 40
for unreproduced scanner output, and it can never promote a finding. Only
the evidence gate in `lib/validate.py` can.

**Tests.** `tests/unit/test_validation.py`, `tests/security/test_gates.py`
(VERIFIED-without-evidence refusal, duplicate refusal, secret-in-record
handling via evidence redaction).
