# modules/correlation

Relates findings to each other: which ones share an asset, an endpoint or
an authentication dependency, which ones declare `requires`/`enables`
links, and which records are duplicates of each other.

## Hard rules (enforced by tests)

- **Correlation never assigns or raises severity.** Outputs reference
  findings by id and contain no severity field anywhere;
  `tests/unit/test_correlation.py` walks the whole output to prove it.
- **A chain is a hypothesis.** `chain_hypotheses` entries carry
  `manual_review_required: true`. Every step must be validated manually
  before a chain is reported as anything.
- **Confidence is capped.** Correlation alone reaches at most `medium`,
  and only when every cluster member is VERIFIED. `high` additionally
  requires an explicit human validation flag.

## Functions

- `finding_graph(findings)` — nodes + edges (same-asset, same-endpoint,
  shared-auth-dependency, declared requires/enables).
- `correlate(findings, human_validated_clusters=())` — graph, clusters
  (size ≥ 2) with their relations and capped confidence, maximal chain
  hypotheses, and the duplicate map.
- `suppress_duplicates(findings)` — groups by normalised title + asset;
  the first record stays primary.
- `confidence_assessment(cluster_ids, findings, human_validated=False)`.

## Input shape

Plain dicts with any of: `id`, `title`, `asset`, `endpoint`, `state`,
`auth_dependency`, `requires`, `enables`. Unknown keys are ignored.
