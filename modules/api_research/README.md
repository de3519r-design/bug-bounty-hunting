# Module: api_research

**Purpose.** REST/GraphQL research support: OpenAPI/Swagger parsing into an
endpoint inventory, security-scheme (auth mechanism) summary, explicitly-
unauthenticated endpoint listing, BOLA/IDOR review-candidate selection
(object-identifier parameters), and excessive-data-exposure flagging on
response objects the researcher already holds.

**Mode / permissions.** Spec analysis is passive. Exercising any endpoint
requires a GatePass; this module performs no network calls itself.

**Honesty rule.** `bola_candidates` returns *review tasks*, not findings. A
candidate becomes a finding only after manual cross-account validation with
program-issued test accounts and canary data (see modules/authz).

**Tests.** `tests/unit/test_modules.py` with the fixture spec in
`tests/fixtures/openapi.json`; mock-API acceptance in
`tests/acceptance/test_workflow.py`.
