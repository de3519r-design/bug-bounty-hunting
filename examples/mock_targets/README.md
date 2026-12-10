# Mock targets

`tests/mocks/mock_server.py` is the local mock target (127.0.0.1 only,
routes /health and /api/users/<id>). Start it with:

    python3 tests/mocks/mock_server.py   # port 8765

`tests/fixtures/openapi.json` is a fixture API spec for the API-research
module. Nothing here points at a real program.
