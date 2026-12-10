# Local lab

The only authorised "target" shipped with this repo is the localhost mock
server (see ../mock_targets/). The acceptance workflow
(tests/acceptance/test_workflow.py) demonstrates the full loop against it:
probe -> evidence -> finding -> VERIFIED -> report. Reproduce it with:

    bash scripts/run_tests.sh
