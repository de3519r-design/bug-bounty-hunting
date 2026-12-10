# modules/graphql

GraphQL security research over artefacts the researcher already holds: an
introspection response, a schema, query documents and error payloads. The
module never calls a live endpoint; generated test cases are tasks that still
need a GatePass before anyone runs them against a real API.

## Functions

- `parse_introspection(data)` — normalise a full introspection response
  (dict or JSON string, wrapper or bare `__schema`) into a schema dict.
- `type_ref_str(ref)` / `named_type(ref)` — render and unwrap type refs.
- `operation_inventory(schema)` — every query, mutation and subscription
  field with args, return types and deprecation flags.
- `sensitive_fields(schema)` — fields with credential or PII-like names.
  A name match is a review lead, never a finding.
- `introspection_analysis(schema, introspection_reachable)` — configuration
  review notes (introspection enabled, sensitive fields, deprecated
  operations, mutation surface), each with its basis stated.
- `analyze_query(doc)` — parse a query document and measure depth, field
  count and complexity per operation, with fragment expansion and cycle
  protection.
- `depth_assessment(analysis, depth_limit, complexity_limit)` — compare
  measurements against limits the researcher supplies. It invents no policy.
- `analyze_error_response(payload)` — flag stack traces, internal paths,
  SQL detail and debug extensions in an error payload; raw messages are
  never echoed back.
- `authorization_test_cases(schema, actors)` — unauthenticated cases for
  every operation, cross-account object cases (BOLA/IDOR review) for
  object-returning operations with identifier arguments, and
  low-privilege cases (BFLA review) for mutations.

## Complexity model

Deliberately simple and documented in the code: every field node costs
1 + the cost of its children; a fragment spread costs the cost of the
fragment body. No per-field weights and no list multipliers. Compare
numbers only against limits measured with the same model.

## Limitations

- The query parser covers the selection-set grammar (fields, aliases,
  arguments, directives, fragments, inline fragments). It does not validate
  documents against a schema and does not evaluate variables or directives.
- Introspection analysis cannot see server-side resolver authorization;
  that is exactly what the generated test cases are for.

## Tests

`tests/unit/test_graphql.py` runs against
`tests/fixtures/graphql-introspection.json` and inline query documents.
No network access.
