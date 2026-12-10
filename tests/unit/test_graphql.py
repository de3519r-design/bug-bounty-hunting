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
from modules.graphql import (parse_introspection, type_ref_str,
                             operation_inventory, sensitive_fields,
                             introspection_analysis, analyze_query,
                             depth_assessment, analyze_error_response,
                             authorization_test_cases)

FX = os.path.join(os.path.dirname(__file__), "..", "fixtures")

def main():
    raw = open(os.path.join(FX, "graphql-introspection.json")).read()
    schema = parse_introspection(raw)
    record("schema roots parsed",
           schema["query_type"] == "Query" and schema["mutation_type"] == "Mutation")
    record("type ref rendering",
           type_ref_str({"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}) == "ID!"
           and type_ref_str({"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}) == "[User]"
           and type_ref_str({"kind": "NON_NULL", "ofType": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}}) == "[User]!")
    record("input fields parsed",
           schema["types"]["UpdateUserInput"]["input_fields"].get("role") == "Role")
    inv = operation_inventory(schema)
    queries = [o for o in inv if o["operation"] == "query"]
    muts = [o for o in inv if o["operation"] == "mutation"]
    record("operation inventory", len(queries) == 3 and len(muts) == 3,
           "q=%d m=%d" % (len(queries), len(muts)))
    record("deprecated operation flagged",
           any(o["field"] == "createApiToken" and o["deprecated"] for o in muts))
    sens = {(s["type"], s["field"]) for s in sensitive_fields(schema)}
    record("sensitive fields found",
           {("User", "passwordHash"), ("User", "ssn"), ("ApiToken", "token")} <= sens,
           str(sorted(sens)))
    notes = introspection_analysis(schema, introspection_reachable=True)
    checks = {n["check"] for n in notes}
    record("introspection analysis notes",
           {"introspection-enabled", "sensitive-fields-in-schema",
            "deprecated-operations", "mutation-surface"} <= checks,
           str(sorted(checks)))
    record("introspection off means no note",
           all(n["check"] != "introspection-enabled"
               for n in introspection_analysis(schema, False)))

    q = analyze_query("{ user(id: 1) { id email apiTokens { id token } } }")
    record("query depth measured", q["max_depth"] == 3, str(q["max_depth"]))
    record("query fields counted", q["total_fields"] == 6, str(q["total_fields"]))
    named = analyze_query("query GetUser($id: ID!) { me: user(id: $id) { id } }")
    record("named op + alias + variables",
           named["operations"][0]["name"] == "GetUser"
           and named["operations"][0]["fields"] == 2)
    frag = analyze_query("""
        query { user(id: 1) { ...Bits } }
        fragment Bits on User { id email }
    """)
    record("fragment spread expanded", frag["total_fields"] == 3,
           str(frag["total_fields"]))
    cyclic = analyze_query("""
        query { user(id: 1) { ...A } }
        fragment A on User { id ...B }
        fragment B on User { email ...A }
    """)
    record("fragment cycle cannot hang", cyclic["total_fields"] == 3,
           str(cyclic["total_fields"]))
    deep = analyze_query("{ a { b { c { d { e } } } } }")
    record("depth limit assessment",
           any(n["check"] == "depth-over-limit"
               for n in depth_assessment(deep, depth_limit=3))
           and depth_assessment(deep) == [])
    try:
        analyze_query("{ user( }")
        record("malformed query rejected", False)
    except ValueError:
        record("malformed query rejected", True)

    err = analyze_error_response({"errors": [{
        "message": "boom",
        "extensions": {"code": "INTERNAL", "stacktrace": ["x"],
                       "exception": {"path": "/srv/app/users.py"}}}]})
    echecks = {n["check"] for n in err}
    record("error payload review",
           {"stacktrace-in-errors", "internal-path-in-errors",
            "error-code"} <= echecks, str(sorted(echecks)))
    record("clean error payload quiet",
           analyze_error_response({"errors": [{"message": "Not found",
                                                "extensions": {"code": "NOT_FOUND"}}]})
           == [{"check": "error-code", "detail": "extensions.code=NOT_FOUND"}])

    cases = authorization_test_cases(schema)
    kinds = {(c["field"], c["case"]) for c in cases}
    record("unauthenticated case for every op", len(
        [c for c in cases if c["case"] == "unauthenticated-access"]) == 6)
    record("cross-account case for object ops",
           ("user", "cross-account-object-access") in kinds
           and ("updateUser", "cross-account-object-access") in kinds)
    record("no cross-account case without object return",
           ("deleteUser", "cross-account-object-access") not in kinds)
    record("low-privilege case for mutations",
           ("deleteUser", "low-privilege-mutation") in kinds
           and ("user", "low-privilege-mutation") not in kinds)
    return finish("unit/graphql")

if __name__ == "__main__":
    sys.exit(main())
