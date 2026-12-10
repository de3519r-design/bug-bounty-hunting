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
from modules.api_research import (parse_openapi, parse_openapi_detailed,
                                  diff_openapi, endpoint_relationships,
                                  classify_parameters,
                                  authorization_boundary_matrix,
                                  mass_assignment_candidates,
                                  prioritize_endpoints, render_api_docs)

FX = os.path.join(os.path.dirname(__file__), "..", "fixtures")

def main():
    v1 = json.load(open(os.path.join(FX, "openapi.json")))
    v2 = json.load(open(os.path.join(FX, "openapi-v2.json")))
    det2 = parse_openapi_detailed(v2)
    post_orders = next(e for e in det2 if e["path"] == "/orders")
    get_user = next(e for e in det2 if e["method"] == "GET" and e["path"] == "/users/{user_id}")
    record("detailed param shape",
           get_user["parameters"][0] == {"name": "user_id", "in": "path",
                                         "required": True, "type": None}
           and get_user["parameters"][1]["name"] == "fields")
    record("request body properties resolved",
           post_orders["request_body_properties"] ==
           ["account_id", "is_priority", "item", "quantity", "role"],
           str(post_orders["request_body_properties"]))

    d = diff_openapi(v1, v2)
    record("diff added endpoints",
           d["added_endpoints"] == ["DELETE /users/{user_id}",
                                    "GET /orders/{order_id}/items"],
           str(d["added_endpoints"]))
    record("diff removed endpoints", d["removed_endpoints"] == ["GET /public/health"])
    record("diff parameter change",
           d["parameter_changes"] == [{"endpoint": "GET /users/{user_id}",
                                       "added": ["fields"], "removed": []}],
           str(d["parameter_changes"]))
    sec = {c["endpoint"]: c for c in d["security_changes"]}
    record("diff security change to unauthenticated",
           sec.get("POST /orders", {}).get("became_unauthenticated") is True)
    record("diff scheme changes",
           d["schemes_added"] == ["oauth"] and d["schemes_removed"] == ["apiKey"]
           and d["schemes_changed"] == [])

    rel = endpoint_relationships(parse_openapi(v2))
    record("endpoint relationships",
           rel["users"]["item"] == ["DELETE /users/{user_id}", "GET /users/{user_id}"]
           and rel["orders"]["collection"] == ["POST /orders"]
           and rel["orders"]["item"] == ["GET /orders/{order_id}/items"],
           str(rel))

    cls = classify_parameters(det2)
    record("parameter classification",
           cls["GET /orders/{order_id}/items"].get("object_id") == ["order_id"]
           and cls["GET /orders/{order_id}/items"].get("pagination") == ["page"]
           and cls["GET /orders/{order_id}/items"].get("sorting") == ["sort"],
           str(cls["GET /orders/{order_id}/items"]))

    matrix = {r["endpoint"]: r for r in authorization_boundary_matrix(det2)}
    record("boundary matrix flags",
           matrix["POST /orders"]["authenticated"] is False
           and "object-level" in matrix["POST /orders"]["review"]
           and matrix["DELETE /users/{user_id}"]["state_changing"] is True
           and matrix["GET /users/{user_id}"]["authenticated"] is True)

    ma = mass_assignment_candidates(v2)
    record("mass assignment candidate",
           ma == [{"endpoint": "POST /orders",
                   "privileged_properties": ["role"]}], str(ma))

    prio = prioritize_endpoints(parse_openapi(v2))
    record("prioritisation puts object endpoints first",
           prio[0]["score"] >= prio[-1]["score"]
           and any("object identifier" in r for r in prio[0]["reasons"]))
    record("prioritisation explains itself",
           all(set(p.keys()) == {"endpoint", "score", "reasons"} for p in prio))

    docs = render_api_docs(parse_openapi(v2), "Fixture API v2")
    record("docs rendered",
           docs.startswith("# Fixture API v2") and "## GET /users/{user_id}" in docs
           and "Authentication: none declared" in docs)
    return finish("unit/api_research")

if __name__ == "__main__":
    sys.exit(main())
