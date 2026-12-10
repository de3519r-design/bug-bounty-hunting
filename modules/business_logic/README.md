# Module: business_logic

**Purpose.** Framework for business-logic research without touching money or
production data: workflow/state-machine modelling, enumeration of illegal
transitions as the review surface, role-confusion candidates, and a
hypothesis tracker with status history. Ships the standard review-area
checklist (price/quantity, coupons, approvals, ownership transfer, replay,
race-condition hypotheses).

**Mode.** `local` for modelling; live workflow exercise needs a GatePass and
test accounts, and real transactions/payments are out of scope entirely.

**Tests.** `tests/unit/test_modules.py` (transition enumeration, tracker
round-trip).

**v1.1.0 additions.** `sequence_bypass_cases` derives step-skipping
attempts from the Workflow state model (a case exists only where a role
has a legitimate multi-step path whose direct edge is not allowed), and
`cross_account_scenarios` emits the standard two-account interference
scenarios for a workflow. Tests: `tests/unit/test_authz_logic.py`.
