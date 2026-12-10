# Module: authz (authentication & authorization)

**Purpose.** Offline analysis + structured review support for auth research:
JWT configuration analysis (decode and flag — **no cracking, no bypass**),
OAuth/OIDC and password-reset review checklists, role/permission matrices,
privilege-difference computation, and cross-account ownership test-case
generation.

**Mode / permissions.** `active` technique class ("authentication testing")
— prohibited outright by some programs (e.g. the example config), always
requires a GatePass, and cross-account cases run ONLY with program-issued
test accounts and self-created canary objects. Never real user data.

**Tests.** `tests/unit/test_modules.py` (JWT flags incl. alg=none, matrices,
ownership cases) with tokens minted locally as fixtures.

**v1.1.0 additions.** Structured case generation for REST surfaces:
`idor_test_cases`, `bfla_cases`, `tenant_isolation_cases`,
`session_state_review` (metadata of the researcher's own test-account
sessions) and `ownership_transition_cases`. Every generated case is
canary-only and carries the stop rule (`CANARY_RULE`): halt the moment a
response contains a real third party's data. Tests:
`tests/unit/test_authz_logic.py`.
