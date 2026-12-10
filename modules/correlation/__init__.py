"""Vulnerability correlation engine: relates findings to each other so a
researcher can see clusters and possible chains.

Correlation is clerical work, not judgement:

- It NEVER assigns or raises a severity. Outputs reference findings by id
  and carry no severity field of their own.
- A chain produced here is an attack-path HYPOTHESIS. It becomes a finding
  only after manual validation of every step, recorded elsewhere.
- Confidence from correlation alone is capped at "medium"; "high" requires
  a human validation record passed in explicitly.

Finding records are plain dicts. Recognised keys: id, title, asset,
endpoint, state, auth_dependency, requires (ids this finding depends on),
enables (ids this finding makes possible). Unknown keys are ignored.
"""
import hashlib
import json

MODULE = {"name": "correlation", "version": "1.0.0",
          "techniques": ["passive research"],
          "mode": "local",
          "permission": "Offline analysis of finding records; no gate needed.",
          "evidence": "Correlation output is working notes. Validated chains "
                      "are recorded via modules.evidence like any finding."}

_RELATIONS = ("same-asset", "same-endpoint", "shared-auth-dependency",
              "requires", "enables")


def _title_hash(title):
    norm = " ".join(str(title or "").lower().split())
    return hashlib.sha256(norm.encode()).hexdigest()


def finding_graph(findings):
    """Build the relationship graph: nodes are finding ids; edges carry the
    relation that connects them. Declared requires/enables edges are
    directed; attribute edges (asset/endpoint/auth) are undirected pairs."""
    edges = []
    by_id = {f["id"]: f for f in findings if f.get("id")}
    ids = sorted(by_id)

    def pair(a, b, relation):
        edges.append({"from": a, "to": b, "relation": relation})

    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            fa, fb = by_id[a], by_id[b]
            if fa.get("asset") and fa.get("asset") == fb.get("asset"):
                pair(a, b, "same-asset")
            if fa.get("endpoint") and fa.get("endpoint") == fb.get("endpoint"):
                pair(a, b, "same-endpoint")
            if fa.get("auth_dependency") and \
                    fa.get("auth_dependency") == fb.get("auth_dependency"):
                pair(a, b, "shared-auth-dependency")
    for f in findings:
        for dep in f.get("requires") or []:
            if dep in by_id:
                edges.append({"from": f["id"], "to": dep,
                              "relation": "requires"})
        for nxt in f.get("enables") or []:
            if nxt in by_id:
                edges.append({"from": f["id"], "to": nxt,
                              "relation": "enables"})
    return {"nodes": ids, "edges": edges}


def _components(graph):
    parent = {n: n for n in graph["nodes"]}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in graph["edges"]:
        ra, rb = find(e["from"]), find(e["to"])
        if ra != rb:
            parent[ra] = rb
    clusters = {}
    for n in graph["nodes"]:
        clusters.setdefault(find(n), []).append(n)
    return sorted((sorted(v) for v in clusters.values()),
                  key=lambda c: c[0])


def _chains(graph):
    """Directed paths of length >= 2 over requires/enables edges. Each path
    is a hypothesis object — deliberately free of any severity field."""
    adj = {}
    for e in graph["edges"]:
        if e["relation"] in ("requires", "enables"):
            adj.setdefault(e["from"], set()).add(e["to"])
    paths = []

    def walk(node, path, seen):
        extended = False
        for nxt in sorted(adj.get(node, ())):
            if nxt in seen:
                continue
            extended = True
            walk(nxt, path + [nxt], seen | {nxt})
        if not extended and len(path) >= 2:
            paths.append(path)

    for start in sorted(adj):
        walk(start, [start], {start})
    # keep maximal paths only: a path that appears as a contiguous run
    # inside a longer path (prefix, suffix or middle) is the same chain
    # seen from a later start, not a separate hypothesis
    def _contained(p, q):
        return any(q[i:i + len(p)] == p for i in range(len(q) - len(p) + 1))
    maximal = [p for p in paths
               if not any(len(q) > len(p) and _contained(p, q) for q in paths)]
    return [{"path": p, "kind": "attack-path-hypothesis",
             "manual_review_required": True,
             "note": "Correlation suggests these findings may chain. Every "
                     "step must be manually validated before this is "
                     "reported as anything; correlation alone confirms "
                     "nothing."} for p in sorted(maximal)]


def suppress_duplicates(findings):
    """Group findings that share a normalised title AND asset. Returns
    {primary_id: [duplicate_ids]}; the first record seen stays primary."""
    groups = {}
    for f in findings:
        key = (_title_hash(f.get("title")), f.get("asset"))
        groups.setdefault(key, []).append(f.get("id"))
    return {ids[0]: ids[1:] for ids in groups.values() if len(ids) > 1}


def confidence_assessment(cluster_ids, findings, human_validated=False):
    """Confidence for a cluster, from member states only. Capped at
    'medium' unless human_validated is explicitly True — and even then the
    rationale says why, so the cap cannot be bypassed silently."""
    by_id = {f["id"]: f for f in findings}
    states = [by_id[i].get("state", "LEAD") for i in cluster_ids
              if i in by_id]
    verified = sum(1 for s in states if s == "VERIFIED")
    if human_validated and states and verified == len(states):
        return {"level": "high",
                "rationale": "all %d member(s) VERIFIED and a human "
                             "validation record was supplied" % len(states)}
    if verified and verified == len(states):
        level, why = "medium", "all members VERIFIED; correlation adds no " \
                               "further certainty without human validation"
    elif verified:
        level, why = "low", "only %d of %d members VERIFIED" % (verified,
                                                                len(states))
    else:
        level, why = "low", "no VERIFIED members"
    return {"level": level, "rationale": why}


def correlate(findings, human_validated_clusters=()):
    """Full correlation pass: graph, clusters, chain hypotheses, duplicate
    map and per-cluster confidence. human_validated_clusters is an iterable
    of cluster keys (first member id) a human has validated."""
    graph = finding_graph(findings)
    clusters = []
    for members in _components(graph):
        if len(members) < 2:
            continue
        clusters.append({
            "members": members,
            "relations": sorted({e["relation"] for e in graph["edges"]
                                 if e["from"] in members
                                 and e["to"] in members}),
            "confidence": confidence_assessment(
                members, findings,
                human_validated=members[0] in human_validated_clusters),
        })
    return {"graph": graph,
            "clusters": clusters,
            "chain_hypotheses": _chains(graph),
            "duplicates": suppress_duplicates(findings)}


def to_json(result):
    return json.dumps(result, indent=2, sort_keys=True)
