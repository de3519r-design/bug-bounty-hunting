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
from modules.api_research import parse_openapi
from modules.authz import (idor_test_cases, bfla_cases,
                           tenant_isolation_cases, session_state_review,
                           ownership_transition_cases, CANARY_RULE)
from modules.business_logic import (Workflow, sequence_bypass_cases,
                                    cross_account_scenarios)

FX = os.path.join(os.path.dirname(__file__), "..", "fixtures")

def main():
    inv = parse_openapi(json.load(open(os.path.join(FX, "openapi.json"))))
    cases = idor_test_cases(inv)
    kinds = {(c["endpoint"], c["case"]) for c in cases}
    record("idor read case generated",
           ("GET /users/{user_id}", "cross-account-read") in kinds)
    record("idor modify case generated",
           ("POST /orders", "cross-account-modify") in kinds)
    record("idor cases carry canary rule",
           all(c["data"] == "canary-only" and c["stop_rule"] == CANARY_RULE
               for c in cases))
    record("no idor case without object params",
           all("health" not in c["endpoint"] for c in cases))

    inv2 = parse_openapi(json.load(open(os.path.join(FX, "openapi-v2.json"))))
    bfla = bfla_cases(inv2 + [{"path": "/admin/users", "method": "DELETE",
                               "parameters": [], "security": None,
                               "has_request_body": False}])
    record("bfla flags destructive + admin paths",
           any(c["endpoint"] == "DELETE /users/{user_id}" for c in bfla)
           and any(c["endpoint"] == "DELETE /admin/users" for c in bfla),
           str([c["endpoint"] for c in bfla]))
    record("bfla quiet for plain reads",
           all(not c["endpoint"].startswith("GET") for c in bfla))

    tic = tenant_isolation_cases([{"id": "o1", "tenant": "t1"},
                                  {"id": "o2", "tenant": "t2"}])
    record("tenant isolation cases",
           len(tic) == 2 and all(c["expected"] == "DENIED" for c in tic))

    now = 1_700_000_000
    notes = session_state_review([
        {"label": "s1", "created": now, "expires": now + 86400 * 90,
         "ip_changes": 5, "ua_changes": 0, "survives_password_change": True},
        {"label": "s2", "created": now, "expires": now + 3600,
         "ip_changes": 0, "ua_changes": 0},
        {"label": "s3", "created": now}])
    checks = {(n["session"], n["check"]) for n in notes}
    record("session review flags",
           {("s1", "survives-password-change"), ("s1", "long-lived-session"),
            ("s1", "many-ip-changes"), ("s3", "no-expiry-recorded")} <= checks,
           str(sorted(checks)))
    record("healthy session quiet",
           all(n["session"] != "s2" for n in notes))

    ot = ownership_transition_cases([
        {"object": "o1", "from_owner": "alice", "to_owner": "bob",
         "consent_recorded": True},
        {"object": "o2", "from_owner": "alice", "to_owner": "carol",
         "consent_recorded": False}])
    record("ownership transition output",
           len(ot["cases"]) == 2
           and [n["object"] for n in ot["notes"]] == ["o2"])

    wf = Workflow("order", ["cart", "paid", "shipped"],
                  [("cart", "paid", "user"), ("paid", "shipped", "admin")])
    bypass = sequence_bypass_cases(wf, ["user", "admin"])
    record("sequence bypass derived",
           bypass == [], str(bypass))  # no role has a >=2-step path to skip
    wf2 = Workflow("kyc", ["start", "docs", "review", "approved"],
                   [("start", "docs", "user"), ("docs", "review", "user"),
                    ("review", "approved", "admin")])
    bypass2 = sequence_bypass_cases(wf2, ["user"])
    record("sequence bypass finds skippable chain",
           any(c["from"] == "start" and c["to"] == "review"
               and c["allowed_path_length"] == 2 for c in bypass2),
           str(bypass2))

    scen = cross_account_scenarios("checkout")
    record("cross-account scenarios complete",
           {s["case"] for s in scen} == {"mid-flow-takeover",
                                         "completion-by-other",
                                         "shared-resource-contention",
                                         "transfer-race"}
           and all("alice" in s["description"] or "both" in s["description"]
                   for s in scen)
           and all(s["data"] == "canary-only" for s in scen))
    return finish("unit/authz_logic")

if __name__ == "__main__":
    sys.exit(main())
