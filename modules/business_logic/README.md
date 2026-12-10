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
