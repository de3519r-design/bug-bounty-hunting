import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
RESULTS = []
def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print("%-4s %-40s %s" % ("PASS" if ok else "FAIL", name, detail))
def finish(suite):
    bad = [n for n, ok in RESULTS if not ok]
    print("%s: %d/%d PASS" % (suite, len(RESULTS) - len(bad), len(RESULTS)))
    return 1 if bad else 0

import json
from modules.correlation import (finding_graph, correlate,
                                 suppress_duplicates, confidence_assessment)

FINDINGS = [
    {"id": "f1", "title": "Reflected XSS in search", "asset": "shop.example",
     "endpoint": "GET /search", "state": "VERIFIED",
     "auth_dependency": "session-cookie", "enables": ["f2"]},
    {"id": "f2", "title": "Session cookie lacks HttpOnly",
     "asset": "shop.example", "endpoint": "GET /search",
     "state": "VERIFIED", "auth_dependency": "session-cookie",
     "enables": ["f3"]},
    {"id": "f3", "title": "Admin panel reachable without step-up auth",
     "asset": "shop.example", "endpoint": "GET /admin", "state": "LEAD"},
    {"id": "f4", "title": "Reflected XSS in search", "asset": "shop.example",
     "endpoint": "GET /search", "state": "LEAD"},
    {"id": "f5", "title": "Verbose errors on a different app",
     "asset": "blog.example", "endpoint": "GET /post", "state": "VERIFIED"},
]


def _walk(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def main():
    graph = finding_graph(FINDINGS)
    rels = {(e["from"], e["to"], e["relation"]) for e in graph["edges"]}
    record("attribute edges built",
           ("f1", "f2", "same-endpoint") in rels
           and ("f1", "f2", "shared-auth-dependency") in rels
           and ("f1", "f3", "same-asset") in rels)
    record("declared chain edges built",
           ("f1", "f2", "enables") in rels and ("f2", "f3", "enables") in rels)
    record("no cross-asset noise edges",
           all(not (a == "f5" or b == "f5") for a, b, _ in rels))

    result = correlate(FINDINGS)
    clusters = [c["members"] for c in result["clusters"]]
    record("cluster groups the shop findings",
           ["f1", "f2", "f3", "f4"] in clusters, str(clusters))
    record("isolated finding stays unclustered",
           all("f5" not in c for c in clusters))

    chains = result["chain_hypotheses"]
    record("one maximal chain hypothesis",
           len(chains) == 1 and chains[0]["path"] == ["f1", "f2", "f3"],
           str(chains))
    record("chain demands manual review",
           chains and chains[0]["manual_review_required"] is True)

    record("correlation output has no severity anywhere",
           all(k != "severity" for k, _ in _walk(result)))

    dups = suppress_duplicates(FINDINGS)
    record("duplicates suppressed by title+asset",
           dups == {"f1": ["f4"]}, str(dups))

    conf = confidence_assessment(["f1", "f2"], FINDINGS)
    record("confidence capped at medium without human validation",
           conf["level"] == "medium", conf["rationale"])
    conf_high = confidence_assessment(["f1", "f2"], FINDINGS,
                                      human_validated=True)
    record("high confidence needs validation + verified members",
           conf_high["level"] == "high")
    conf_mixed = confidence_assessment(["f1", "f3"], FINDINGS,
                                       human_validated=True)
    record("unverified member blocks high confidence",
           conf_mixed["level"] == "low", conf_mixed["rationale"])

    record("output is JSON serialisable",
           isinstance(json.loads(json.dumps(result)), dict))
    return finish("unit/correlation")

if __name__ == "__main__":
    sys.exit(main())
