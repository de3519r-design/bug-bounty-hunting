# Quickstart

    bash install.sh
    bash scripts/doctor.sh                                   # environment health
    python3 integrations/xeiran/bbx.py tools check           # 15 tool adapters
    python3 integrations/xeiran/bbx.py programs list         # program configs
    python3 scripts/validation/finding_validator.py check examples/finding.json
    python3 tests/acceptance/test_workflow.py                # full loop on the local mock

Plan a gated recon pass (nothing runs):

    python3 integrations/xeiran/bbx.py recon plan <program-config.json> <scope.txt>

Run the gated pipeline itself only against a verified program config:

    ./hunt.sh --program <id> --scope-file <scope.txt> --program-rules-checked --execute
